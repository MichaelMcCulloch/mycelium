// SPDX-License-Identifier: AGPL-3.0-or-later
// MyceliumAppleApp — Universal SwiftUI Entry Point for iOS 16+, iPadOS 16+, and macOS 13+

import SwiftUI
#if canImport(AVFoundation)
import AVFoundation
#endif
#if canImport(CoreBluetooth)
import CoreBluetooth
#endif

extension MyceliumNavTab {
    public var systemIcon: String {
        switch self {
        case .home: return "house"
        case .messages: return "bubble.left.and.bubble.right"
        case .friends: return "person.2"
        case .events: return "calendar"
        case .profile: return "person.crop.circle"
        }
    }

    public var activeSystemIcon: String {
        switch self {
        case .home: return "house.fill"
        case .messages: return "bubble.left.and.bubble.right.fill"
        case .friends: return "person.2.fill"
        case .events: return "calendar"
        case .profile: return "person.crop.circle.fill"
        }
    }
}

@main
public struct MyceliumAppleApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var store = MyceliumStore()
    @StateObject private var endpointMonitor = AppleEndpointMonitor()

    public init() {}

    public var body: some Scene {
        WindowGroup {
            MyceliumRootShell()
                .environmentObject(store)
                .environmentObject(endpointMonitor)
                .preferredColorScheme(store.appearanceMode.preferredColorScheme)
                .task {
                    let storeRef = store
                    endpointMonitor.onNetworkPathChanged = { [weak storeRef] ips in
                        guard let storeRef else { return }
                        Task { await storeRef.notifyNetworkHandover(localIps: ips) }
                    }
                    endpointMonitor.startMonitoring()
                    await store.bootNodeSilently()
                }
                .onOpenURL { url in Task { await store.handleIncomingUrl(url) } }
                .onChange(of: scenePhase) { newPhase in
                    if newPhase == .active { store.setAppForeground(true) }
                    else if newPhase == .background { store.setAppForeground(false) }
                }
        }
        #if os(macOS)
        .defaultSize(width: 1240, height: 820)
        #endif
    }
}

public struct MyceliumRootShell: View {
    @EnvironmentObject private var store: MyceliumStore
    @EnvironmentObject private var endpointMonitor: AppleEndpointMonitor
    @Environment(\.colorScheme) private var colorScheme
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    @State private var showAddFriendSheet = false
    @State private var addFriendInitialTab: AddFriendSheet.TopTab = .pair
    @State private var showComposePostSheet = false
    @State private var showSettingsSheet = false
    #if canImport(CoreBluetooth)
    @State private var blePermissionWarmup: CBCentralManager?
    #endif
    @FocusState private var isCompactSearchFocused: Bool

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var useExpandedLayout: Bool {
        #if os(macOS)
        return true
        #else
        return horizontalSizeClass == .regular
        #endif
    }

    private var hasAnyRootModalOpen: Bool {
        showAddFriendSheet
            || showComposePostSheet
            || showSettingsSheet
            || store.showNotificationCategoriesSheet
            || store.lightboxMediaUrl != nil
            || store.activePostThreadIdFromNav != nil
    }

    private var effectiveBaseRoute: NavRoute {
        if case .postThread = store.navStack.current {
            return store.navStack.routes.dropLast().reversed().first(where: {
                if case .postThread = $0 { return false }
                return true
            }) ?? .tab(store.navStack.activeTab)
        }
        return store.navStack.current
    }

    private var effectiveBaseRouteBackLabel: String {
        if case .postThread = store.navStack.current {
            if let baseIdx = store.navStack.routes.lastIndex(where: {
                if case .postThread = $0 { return false }
                return true
            }), baseIdx >= 1 {
                return store.navStack.routes[baseIdx - 1].backLabel
            }
            return "Back"
        }
        return store.backButtonLabel
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Group {
                if !store.hasCompletedOnboarding { OnboardingView() }
                else if useExpandedLayout { expandedDesktopAndTabletShell }
                else { compactIphoneTabShell }
            }
            .onAppear {
                if store.hasCompletedOnboarding { requestStartupPermissionsIfNeeded() }
            }
            .onChange(of: store.hasCompletedOnboarding) { onboarded in
                if onboarded { requestStartupPermissionsIfNeeded() }
            }
            if let toast = store.toastMessage, !toast.isEmpty {
                Text(toast).font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.canvas)
                    .padding(.horizontal, 18).padding(.vertical, 10)
                    .background(Capsule().fill(palette.inkPrimary)).shadow(radius: 8).padding(.bottom, 76)
                    .transition(.opacity)
            }
        }
        .background(
            Button("") {
                if store.navStack.canPop && !hasAnyRootModalOpen {
                    store.navigateBack()
                }
            }
            .keyboardShortcut("[", modifiers: .command)
            .opacity(0)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        )
        #if os(macOS)
        .onExitCommand {
            if store.navStack.canPop && !hasAnyRootModalOpen {
                store.navigateBack()
            }
        }
        #endif
        .onChange(of: store.modalDismissEpoch) { _ in
            showAddFriendSheet = false
            addFriendInitialTab = .pair
            showComposePostSheet = false
            showSettingsSheet = false
            isCompactSearchFocused = false
        }
        .onReceive(NotificationCenter.default.publisher(for: .myceliumOpenAirShareSheet)) { _ in
            addFriendInitialTab = .airShare
            showAddFriendSheet = true
        }
        .background(palette.canvas.ignoresSafeArea())
        .sheet(isPresented: $showAddFriendSheet, onDismiss: { addFriendInitialTab = .pair }) {
            AddFriendSheet(initialTopTab: addFriendInitialTab).environmentObject(store).environmentObject(endpointMonitor).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $showComposePostSheet) {
            NewPostComposerSheet().environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
        }
        .sheet(isPresented: $showSettingsSheet) {
            SettingsSheet().environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
        }
        .sheet(isPresented: Binding(
            get: { !showSettingsSheet && store.showNotificationCategoriesSheet },
            set: { if !$0 { store.showNotificationCategoriesSheet = false } }
        )) {
            NotificationCategoriesSheet().environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible)
        }
        .sheet(isPresented: Binding(
            get: { store.activePostThreadIdFromNav != nil },
            set: { if !$0 { store.closePostThread() } }
        )) {
            if let postId = store.activePostThreadIdFromNav {
                PostThreadSheet(
                    postId: postId,
                    thread: store.activeThread ?? store.threadCacheByPostId[postId],
                    onDismiss: { store.closePostThread() }
                )
                    .environmentObject(store)
                    #if os(macOS)
                    .frame(minWidth: 520, minHeight: 620)
                    #endif
            }
        }
        #if os(macOS)
        .sheet(isPresented: Binding(get: { store.lightboxMediaUrl != nil }, set: { if !$0 { store.lightboxMediaUrl = nil } })) {
            if let mediaUrl = store.lightboxMediaUrl { PostPhotoLightboxView(mediaDataUrl: mediaUrl) { store.lightboxMediaUrl = nil }.frame(minWidth: 640, minHeight: 520) }
        }
        #else
        .fullScreenCover(isPresented: Binding(get: { store.lightboxMediaUrl != nil }, set: { if !$0 { store.lightboxMediaUrl = nil } })) {
            if let mediaUrl = store.lightboxMediaUrl { PostPhotoLightboxView(mediaDataUrl: mediaUrl) { store.lightboxMediaUrl = nil } }
        }
        #endif
    }

    private func selectTab(_ newTab: MyceliumNavTab) {
        isCompactSearchFocused = false
        store.selectTab(newTab)
    }

    private func toggleCompactSearch() {
        if store.isSearchActive {
            isCompactSearchFocused = false
            store.closeSearch()
        } else {
            store.openSearch()
            DispatchQueue.main.async { isCompactSearchFocused = true }
        }
    }

    private var searchQueryBinding: Binding<String> {
        Binding(
            get: { store.searchQuery },
            set: { store.updateSearchQuery($0) }
        )
    }

    private var compactSearchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(palette.inkSecondary)
            TextField("Search...", text: searchQueryBinding)
                .textFieldStyle(.plain)
                .foregroundStyle(palette.inkPrimary)
                .focused($isCompactSearchFocused)
            if !store.searchQuery.isEmpty {
                Button { store.updateSearchQuery("") } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(palette.inkTertiary) }.buttonStyle(.plain)
                    .accessibilityLabel("Clear search")
            }
            Button("Cancel") {
                isCompactSearchFocused = false
                store.closeSearch()
            }
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(palette.brandPrimary)
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14).frame(height: 40).background(Capsule().fill(palette.subtle))
        .overlay(Capsule().stroke(palette.hairline, lineWidth: 1)).padding(.horizontal, 16).padding(.vertical, 8).background(palette.canvas)
        .onAppear {
            if store.isSearchActive {
                DispatchQueue.main.async { isCompactSearchFocused = true }
            }
        }
    }

    private func universalSearchContent(query: String) -> some View {
        UniversalSearchOverlayView(
            query: query,
            onSelectFriend: { friend in
                isCompactSearchFocused = false
                store.openAuthorProfile(
                    peerId: friend.id,
                    handle: friend.handle,
                    shortTag: friend.shortTag,
                    displayName: friend.displayName,
                    avatarDataUrl: friend.avatarDataUrl,
                    avatarColorHex: friend.avatarColorHex,
                    rootId: friend.rootId
                )
            },
            onSelectConversation: { conv in
                isCompactSearchFocused = false
                store.openConversation(channelId: conv.id)
            },
            onSelectMessage: { msg in
                isCompactSearchFocused = false
                store.openConversation(channelId: msg.channel)
            },
            onSelectEvent: { ev in
                isCompactSearchFocused = false
                store.openEvent(eventId: ev.id)
            },
            onSelectPost: { post in
                isCompactSearchFocused = false
                store.openPostThread(post)
            },
            onOpenPostLink: { uri in
                isCompactSearchFocused = false
                Task { await store.openPostDeepLink(uri) }
            }
        )
    }

    @ViewBuilder
    private func activeTabView(for tab: MyceliumNavTab) -> some View {
        switch tab {
        case .home: HomeFeedView(onOpenAddFriend: { showAddFriendSheet = true }, onOpenComposePost: { showComposePostSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        case .messages: MessagesView(onOpenAddFriend: { showAddFriendSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        case .friends: FriendsView(onOpenAddFriend: { showAddFriendSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        case .events: EventsView(onOpenAddFriend: { showAddFriendSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        case .profile: ProfileView(explicitProfileId: "local", onOpenAddFriend: { showAddFriendSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        }
    }

    @ViewBuilder
    private func routeView(for route: NavRoute) -> some View {
        switch route {
        case .tab(let tab):
            activeTabView(for: tab)
        case .chatThread(let conversationId):
            MessagesView(
                explicitConversationId: conversationId,
                onOpenAddFriend: { showAddFriendSheet = true },
                onOpenSettings: { showSettingsSheet = true },
                onToggleSearch: toggleCompactSearch,
                isSearchActive: store.isSearchActive
            )
        case .userProfile(let peerId):
            ProfileView(
                explicitProfileId: peerId,
                backTitle: effectiveBaseRouteBackLabel,
                onBack: { store.navigateBack() },
                onOpenAddFriend: { showAddFriendSheet = true },
                onOpenSettings: { showSettingsSheet = true },
                onToggleSearch: toggleCompactSearch,
                isSearchActive: store.isSearchActive
            )
        case .search:
            let trimmedSearchQuery = store.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedSearchQuery.isEmpty {
                universalSearchContent(query: store.searchQuery)
            } else if store.isSearchActive && !useExpandedLayout {
                SearchEmptyPromptView(palette: palette)
            } else {
                activeTabView(for: store.navStack.activeTab)
            }
        case .eventFocus:
            EventsView(onOpenAddFriend: { showAddFriendSheet = true }, onOpenSettings: { showSettingsSheet = true }, onToggleSearch: toggleCompactSearch, isSearchActive: store.isSearchActive)
        case .postThread:
            routeView(for: effectiveBaseRoute)
        }
    }

    private var showCompactSearchBar: Bool {
        if store.isSearchActive { return true }
        if case .search = effectiveBaseRoute { return true }
        return false
    }

    private var hideCompactTabBar: Bool {
        if case .chatThread = effectiveBaseRoute { return true }
        if store.activeChannelId != nil { return true }
        if case .userProfile = effectiveBaseRoute { return true }
        if case .search = effectiveBaseRoute { return true }
        if store.isSearchActive { return true }
        return false
    }

    private func navBadgeCount(for tab: MyceliumNavTab) -> Int {
        switch tab {
        case .messages: return store.unreadMessagesTotal
        case .friends: return store.pendingFriendsBadgeTotal
        default: return 0
        }
    }

    private var compactIphoneTabShell: some View {
        VStack(spacing: 0) {
            if showCompactSearchBar { compactSearchBar; Rectangle().fill(palette.hairline).frame(height: 1) }
            if hideCompactTabBar {
                routeView(for: effectiveBaseRoute)
            } else {
                TabView(selection: Binding(get: { store.activeTab }, set: { selectTab($0) })) {
                    ForEach(MyceliumNavTab.allCases) { tab in
                        Group {
                            if tab == store.activeTab {
                                routeView(for: effectiveBaseRoute)
                            } else {
                                activeTabView(for: tab)
                            }
                        }
                        .tabItem { Label(tab.rawValue, systemImage: store.activeTab == tab ? tab.activeSystemIcon : tab.systemIcon) }
                        .badge(navBadgeCount(for: tab))
                        .tag(tab)
                    }
                }.tint(palette.brandPrimary)
            }
        }
    }

    private var expandedDesktopAndTabletShell: some View {
        GeometryReader { geo in
            HStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        MyceliumBrandMarkView(size: 32)
                        Text("Mycelium").font(.system(size: 24, weight: .bold)).foregroundStyle(palette.inkPrimary)
                    }.padding(.horizontal, 12).padding(.top, 20).padding(.bottom, 8)

                    ForEach(MyceliumNavTab.allCases) { tab in
                        let badgeCount = navBadgeCount(for: tab)
                        Button { selectTab(tab) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: store.activeTab == tab ? tab.activeSystemIcon : tab.systemIcon).font(.system(size: 18, weight: .semibold))
                                Text(tab.rawValue).font(.system(size: 16, weight: store.activeTab == tab ? .bold : .medium))
                                Spacer()
                                if badgeCount > 0 {
                                    Text(badgeCount > 99 ? "99+" : "\(badgeCount)")
                                        .font(.system(size: 12, weight: .bold))
                                        .monospacedDigit()
                                        .foregroundStyle(Color.white)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Capsule().fill(palette.brandPrimary))
                                }
                            }
                            .padding(.horizontal, 14).frame(minHeight: MyceliumTokens.minHitTarget)
                            .foregroundStyle(store.activeTab == tab ? palette.brandPrimary : palette.inkPrimary)
                            .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(store.activeTab == tab ? palette.brandTint : Color.clear))
                        }.buttonStyle(.plain)
                    }
                    railActionButton("qrcode", title: "Add a Friend") { showAddFriendSheet = true }.padding(.top, 4)
                    railActionButton("gearshape", title: "Settings") { showSettingsSheet = true }
                    Button { showComposePostSheet = true } label: {
                        Text("New Post").font(.system(size: 15, weight: .bold)).foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 44).background(Capsule().fill(palette.brandPrimary))
                    }.buttonStyle(.plain).padding(.top, 8)
                    Spacer()
                }.padding(.horizontal, 16).frame(width: 240).background(palette.canvas)

                Rectangle().fill(palette.hairline).frame(width: 1)
                Group {
                    routeView(for: store.navStack.current)
                }.frame(maxWidth: 600, maxHeight: .infinity).background(palette.canvas)

                if geo.size.width >= 1024 {
                    Rectangle().fill(palette.hairline).frame(width: 1)
                    contextualRightRail.frame(width: 320).background(palette.canvas)
                }
                Spacer(minLength: 0)
            }.frame(maxWidth: .infinity, maxHeight: .infinity).background(palette.canvas)
        }
    }

    private func railActionButton(_ icon: String, title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) { Image(systemName: icon); Text(title).font(.system(size: 15, weight: .semibold)); Spacer() }
                .padding(.horizontal, 14).frame(minHeight: MyceliumTokens.minHitTarget)
                .foregroundStyle(palette.inkPrimary).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
        }.buttonStyle(.plain)
    }

    private var contextualRightRail: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").foregroundStyle(palette.inkSecondary)
                    TextField("Search...", text: searchQueryBinding).textFieldStyle(.plain).foregroundStyle(palette.inkPrimary)
                    if !store.searchQuery.isEmpty {
                        Button { store.updateSearchQuery("") } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(palette.inkTertiary) }.buttonStyle(.plain)
                            .accessibilityLabel("Clear search")
                    }
                    if store.isSearchActive || store.navStack.routes.contains(.search) {
                        Button("Close") { store.closeSearch() }
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.brandPrimary)
                            .buttonStyle(.plain)
                            .accessibilityLabel("Close search")
                    }
                }.padding(.horizontal, 14).frame(height: 40).background(Capsule().fill(palette.subtle))

                VStack(alignment: .leading, spacing: 10) {
                    Text("Upcoming Events").font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                    if store.events.isEmpty {
                        Text("No upcoming events").font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                    } else {
                        ForEach(store.events.prefix(2)) { ev in
                            Button { store.openEvent(eventId: ev.id) } label: {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(ev.title).font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                    Text("\(formatLocalEventTime(startsUnixS: ev.startsUnixS, fallback: ev.startsLabel)) · \(ev.goingCount) going").font(.system(size: 12)).foregroundStyle(palette.inkSecondary)
                                }.frame(maxWidth: .infinity, alignment: .leading)
                            }.buttonStyle(.plain)
                        }
                    }
                }.padding(16).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(palette.subtle))

                VStack(alignment: .leading, spacing: 10) {
                    Text("Connect in Person").font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                    Text("Scan a friend's QR code, use nearby sound, or share an invite link.").font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                    Button { showAddFriendSheet = true } label: {
                        Text("Add a Friend").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                            .padding(.horizontal, 16).frame(minHeight: 36).background(Capsule().fill(palette.brandTint))
                    }.buttonStyle(.plain)
                }.padding(16).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(palette.subtle))

                if store.pendingIntroductionCount > 0 {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Introductions").font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                        let pendingCount = store.pendingIntroductionCount
                        Text(pendingCount == 1 ? "You have 1 friend introduction waiting." : "You have \(pendingCount) friend introductions waiting.")
                            .font(.system(size: 13)).foregroundStyle(palette.inkSecondary)
                        Button {
                            store.friendsSubcategory = .introductions
                            store.selectTab(.friends)
                        } label: {
                            Text("Review").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 16).frame(minHeight: 36).background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                    }.padding(16).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(palette.subtle))
                }
            }.padding(20)
        }
    }

    private func requestStartupPermissionsIfNeeded() {
        #if canImport(AVFoundation)
        if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
            AVCaptureDevice.requestAccess(for: .video) { _ in }
        }
        #endif
        #if canImport(CoreBluetooth)
        if !AppleBleProximityMeshManager.shared.isRunning
            && blePermissionWarmup == nil
            && CBManager.authorization == .notDetermined {
            blePermissionWarmup = CBCentralManager(delegate: nil, queue: nil)
        }
        #endif
    }
}

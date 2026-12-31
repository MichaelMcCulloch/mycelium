// SPDX-License-Identifier: AGPL-3.0-or-later
// EventsView — Going-Gated Event Cards, Invites, Deadlines, Potluck, & Event Chat

import CoreGraphics
import SwiftUI
#if os(iOS)
import EventKit
import EventKitUI
import UIKit
#elseif os(macOS)
import AppKit
#endif

public struct EventsView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openURL) private var openURL

    var onOpenAddFriend: () -> Void = {}, onOpenSettings: () -> Void = {}, onToggleSearch: () -> Void = {}, isSearchActive: Bool = false
    @State private var showCreateEventSheet = false
    @State private var selectedFilter: MyceliumFeedFilter = .following
    @State private var editTargetEvent: MyceliumEventItem?
    @State private var deleteTargetEvent: MyceliumEventItem?
    @State private var inviteTargetEvent: MyceliumEventItem?
    @State private var checkinQrTargetEvent: MyceliumEventItem?
    @State private var checkinScanTargetEvent: MyceliumEventItem?
    @State private var highlightedEventId: String?
    #if os(iOS)
    @State private var calendarTargetEvent: MyceliumEventItem?
    #endif

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var visibleFilters: [MyceliumFeedFilter] {
        store.localBoardOptedIn ? [.following, .friends, .local] : [.following, .friends]
    }
    private func eventMatchesFilter(_ ev: MyceliumEventItem, filter: MyceliumFeedFilter) -> Bool {
        switch filter {
        case .following:
            return !ev.isLocal
        case .friends:
            guard !ev.isLocal else { return false }
            if ev.isHost || ev.parentGroupId != nil { return true }
            return store.friends.contains { f in
                f.isFriend && (f.id == ev.hostPeerId || (!f.rootId.isEmpty && f.rootId == ev.hostRootId))
            }
        case .local:
            return store.localBoardOptedIn && ev.isLocal
        }
    }
    private var filteredEvents: [MyceliumEventItem] {
        store.events.filter { eventMatchesFilter($0, filter: selectedFilter) }
    }
    private var showBackFromEventFocus: Bool {
        if case .eventFocus = store.navStack.current, store.canNavigateBack {
            return true
        }
        return false
    }

    public var body: some View {
        VStack(spacing: 0) {
            if showBackFromEventFocus {
                HStack(spacing: 10) {
                    Button { store.navigateBack() } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "chevron.left").font(.system(size: 16, weight: .semibold))
                            Text(store.backButtonLabel).font(.system(size: 15, weight: .semibold))
                        }
                        .foregroundStyle(palette.brandPrimary)
                        .frame(minHeight: MyceliumTokens.minHitTarget)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Back to \(store.backButtonLabel)")

                    Text("Event")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    Button { showCreateEventSheet = true } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "plus").font(.system(size: 12.5, weight: .bold))
                            Text("Create Event").font(.system(size: 13, weight: .semibold))
                        }
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 12)
                        .frame(minHeight: 34)
                        .background(Capsule().fill(palette.brandPrimary))
                    }.buttonStyle(.plain)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 6)
                .background(palette.canvas)
            } else {
                MyceliumTopAppBar(
                    title: "Events",
                    palette: palette,
                    isSearchActive: isSearchActive,
                    onToggleSearch: onToggleSearch,
                    onOpenAddFriend: onOpenAddFriend,
                    onOpenSettings: onOpenSettings
                )
            }

            HStack(spacing: 8) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(visibleFilters) { filter in
                            let isSelected = (filter == selectedFilter)
                            Button { selectedFilter = filter } label: {
                                VStack(spacing: 8) {
                                    HStack(spacing: 5) {
                                        if filter == .local {
                                            Image(systemName: "wave.3.right").font(.system(size: 12, weight: .semibold))
                                        }
                                        Text(filter.rawValue).font(.system(size: 13.5, weight: isSelected ? .bold : .medium))
                                    }
                                    .foregroundStyle(isSelected ? palette.inkPrimary : palette.inkSecondary)
                                    .lineLimit(1).fixedSize(horizontal: true, vertical: false)
                                    Capsule().fill(isSelected ? palette.brandPrimary : Color.clear).frame(height: 3)
                                }.padding(.horizontal, 10).padding(.top, 8)
                            }.buttonStyle(.plain)
                        }
                    }.padding(.leading, 12).padding(.trailing, 4)
                }
                if !showBackFromEventFocus {
                    Button { showCreateEventSheet = true } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "plus").font(.system(size: 12.5, weight: .bold))
                            Text("Create Event").font(.system(size: 13, weight: .semibold)).lineLimit(1)
                        }
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 12)
                        .frame(minHeight: 34)
                        .background(Capsule().fill(palette.brandPrimary))
                    }
                    .buttonStyle(.plain)
                    .padding(.trailing, 12)
                }
            }
            .background(palette.canvas)
            .onChange(of: store.localBoardOptedIn) { optedIn in
                if !optedIn && selectedFilter == .local {
                    selectedFilter = .following
                }
            }
            Rectangle().fill(palette.hairline).frame(height: 1)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 16) {
                        if filteredEvents.isEmpty {
                            cleanSlateEventsEmptyState
                        } else {
                            ForEach(Array(filteredEvents.enumerated()), id: \.element.id) { index, event in
                                GoingGatedEventCard(
                                    event: event,
                                    bannerIndex: index,
                                    isHighlighted: highlightedEventId == event.id,
                                    isUnlockingVenue: store.unlockingVenueEventIds.contains(event.id),
                                    shareText: store.composedEventShareText(for: event),
                                    palette: palette,
                                    onSelectRsvp: { choice in
                                        Task { await store.rsvpEvent(eventId: event.id, choice: choice) }
                                    },
                                    onOpenEventChat: { store.openEventChat(for: event) },
                                    onOpenDirections: { addr, onCopied in
                                        openAddressInMaps(addr, onCopied: onCopied)
                                    },
                                    onCopyAddress: { addr in
                                        copyAddressToPasteboard(addr)
                                    },
                                    onAddToCalendar: {
                                        addEventToCalendar(event)
                                    },
                                    onOpenProfile: { peerId, handle, displayName, avatarUrl, rootId in
                                        store.openAuthorProfile(
                                            peerId: peerId,
                                            handle: handle,
                                            displayName: displayName,
                                            avatarDataUrl: avatarUrl,
                                            rootId: rootId
                                        )
                                    },
                                    onOpenMention: { span in store.openMention(span) },
                                    onInvite: { inviteTargetEvent = event },
                                    onShowCheckinQr: { checkinQrTargetEvent = event },
                                    onScanCheckin: { checkinScanTargetEvent = event },
                                    onEdit: { editTargetEvent = event },
                                    onDelete: { deleteTargetEvent = event }
                                )
                                .id(event.id)
                            }
                        }
                    }.padding(.horizontal, 16).padding(.bottom, 24)
                }
                .onAppear {
                    focusPendingEventIfNeeded(proxy: proxy)
                }
                .onChange(of: store.focusedEventId) { _ in
                    focusPendingEventIfNeeded(proxy: proxy)
                }
                .onChange(of: store.events) { _ in
                    focusPendingEventIfNeeded(proxy: proxy)
                }
                .onChange(of: selectedFilter) { _ in
                    focusPendingEventIfNeeded(proxy: proxy)
                }
            }
        }
        .background(palette.canvas)
        .onChange(of: store.modalDismissEpoch) { _ in
            showCreateEventSheet = false
            editTargetEvent = nil
            deleteTargetEvent = nil
            inviteTargetEvent = nil
            checkinQrTargetEvent = nil
            checkinScanTargetEvent = nil
            #if os(iOS)
            calendarTargetEvent = nil
            #endif
        }
        .sheet(isPresented: $showCreateEventSheet) { CreateEventSheet().environmentObject(store).presentationDetents([.large]).presentationDragIndicator(.visible) }
        .sheet(item: $editTargetEvent) { ev in EditEventSheet(event: ev).environmentObject(store).presentationDetents([.large]).presentationDragIndicator(.visible) }
        .sheet(item: $inviteTargetEvent) { ev in InviteToEventSheet(event: ev).environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible) }
        .sheet(item: $checkinQrTargetEvent) { ev in EventCheckinQrSheet(event: ev).environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible) }
        .sheet(item: $checkinScanTargetEvent) { ev in EventCheckinScanSheet(event: ev).environmentObject(store).presentationDetents([.medium, .large]).presentationDragIndicator(.visible) }
        #if os(iOS)
        .sheet(item: $calendarTargetEvent) { ev in
            EventKitEditorView(
                event: ev,
                unlockedLocation: unlockedVenue(for: ev)
            ) { action in
                calendarTargetEvent = nil
                if action == .saved {
                    store.showToast("Added to calendar")
                }
            }
            .ignoresSafeArea()
        }
        #endif
        .alert(
            "Delete event?",
            isPresented: Binding(
                get: { deleteTargetEvent != nil },
                set: { if !$0 { deleteTargetEvent = nil } }
            ),
            presenting: deleteTargetEvent
        ) { target in
            Button("Cancel", role: .cancel) { deleteTargetEvent = nil }
            Button("Delete", role: .destructive) {
                let targetId = target.id
                deleteTargetEvent = nil
                Task { await store.deleteGathering(eventId: targetId) }
            }
        } message: { target in
            Text("This will permanently delete \"\(target.title)\" for everyone invited.")
        }
    }

    private func mapsUrl(scheme: String, host: String, address: String) -> URL? {
        var components = URLComponents()
        components.scheme = scheme
        components.host = host
        components.path = host.isEmpty ? "" : "/"
        components.queryItems = [URLQueryItem(name: "q", value: address)]
        return components.url
    }

    private func openAddressInMaps(_ address: String, onCopied: @escaping () -> Void) {
        let clean = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        let nativeUrl = mapsUrl(scheme: "maps", host: "", address: clean)
        let webUrl = mapsUrl(scheme: "https", host: "maps.apple.com", address: clean)
        #if os(iOS)
        if let nativeUrl {
            UIApplication.shared.open(nativeUrl, options: [:]) { opened in
                if opened { return }
                if let webUrl {
                    UIApplication.shared.open(webUrl, options: [:]) { webOpened in
                        if !webOpened {
                            Task { @MainActor in
                                self.copyAddressToPasteboard(clean)
                                onCopied()
                            }
                        }
                    }
                } else {
                    Task { @MainActor in
                        self.copyAddressToPasteboard(clean)
                        onCopied()
                    }
                }
            }
        } else if let webUrl {
            UIApplication.shared.open(webUrl, options: [:]) { webOpened in
                if !webOpened {
                    Task { @MainActor in
                        self.copyAddressToPasteboard(clean)
                        onCopied()
                    }
                }
            }
        } else {
            copyAddressToPasteboard(clean)
            onCopied()
        }
        #elseif os(macOS)
        if let nativeUrl, NSWorkspace.shared.open(nativeUrl) {
            return
        }
        if let webUrl, NSWorkspace.shared.open(webUrl) {
            return
        }
        copyAddressToPasteboard(clean)
        onCopied()
        #else
        if let webUrl { openURL(webUrl) } else { copyAddressToPasteboard(clean); onCopied() }
        #endif
    }

    private func copyAddressToPasteboard(_ address: String) {
        let clean = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        #if os(iOS)
        UIPasteboard.general.string = clean
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(clean, forType: .string)
        #endif
        store.showToast("Address copied")
    }

    private func addEventToCalendar(_ event: MyceliumEventItem) {
        guard !event.isDeleted else { return }
        let safeLocation = unlockedVenue(for: event)
        #if os(iOS)
        let status = EKEventStore.authorizationStatus(for: .event)
        if status == .denied || status == .restricted {
            store.showToast("Calendar access is off in Settings.")
            return
        }
        calendarTargetEvent = event
        #elseif os(macOS)
        let ics = buildEventIcsContent(event: event, unlockedLocation: safeLocation)
        let slug = event.eventId.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }.prefix(32)
        let fileName = "mycelium-event-\(slug.isEmpty ? "invite" : String(slug)).ics"
        let fileUrl = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
        do {
            try ics.write(to: fileUrl, atomically: true, encoding: .utf8)
            if !NSWorkspace.shared.open(fileUrl) {
                store.showToast("Couldn't open Calendar.")
            }
        } catch {
            store.showToast("Couldn't create calendar invite.")
        }
        #else
        store.showToast("Calendar export isn't available on this device.")
        #endif
    }

    private func focusPendingEventIfNeeded(proxy: ScrollViewProxy) {
        guard let targetId = store.focusedEventId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !targetId.isEmpty else { return }
        guard let matched = store.events.first(where: { $0.id == targetId || $0.id.hasPrefix(targetId) }) else {
            return
        }
        // Switch `selectedFilter` to the target event's scope first and keep `focusedEventId` intact
        // until the matching tab has mounted `matched.id` in `filteredEvents`.
        if !eventMatchesFilter(matched, filter: selectedFilter) {
            if matched.isLocal {
                guard store.localBoardOptedIn else {
                    store.focusedEventId = nil
                    return
                }
                selectedFilter = .local
                return
            } else {
                selectedFilter = .following
                return
            }
        }
        let matchedId = matched.id
        highlightedEventId = matchedId
        store.focusedEventId = nil
        DispatchQueue.main.async {
            withAnimation(.easeInOut(duration: 0.28)) {
                proxy.scrollTo(matchedId, anchor: .top)
            }
        }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 2_400_000_000)
            if highlightedEventId == matchedId {
                withAnimation(.easeOut(duration: 0.35)) {
                    highlightedEventId = nil
                }
            }
        }
    }

    private var cleanSlateEventsEmptyState: some View {
        VStack(spacing: 12) {
            Circle().fill(palette.brandTint).frame(width: 56, height: 56).overlay(Image(systemName: "calendar").font(.system(size: 24)).foregroundStyle(palette.brandPrimary))
            Text("No upcoming events").font(.system(size: 19, weight: .bold)).foregroundStyle(palette.inkPrimary)
            Button { showCreateEventSheet = true } label: {
                Label("Create Event", systemImage: "plus").font(.system(size: 14, weight: .semibold)).foregroundStyle(Color.white)
                    .padding(.horizontal, 18).frame(minHeight: 40).background(Capsule().fill(palette.brandPrimary))
            }.buttonStyle(.plain).padding(.top, 4)
        }.padding(.horizontal, 24).padding(.vertical, 28).frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 22).fill(palette.subtle)).overlay(RoundedRectangle(cornerRadius: 22).stroke(palette.hairline, lineWidth: 1)).padding(.vertical, 20)
    }
}

private func unlockedVenue(for event: MyceliumEventItem) -> String? {
    guard event.isHost || event.myRsvp == .going else { return nil }
    let clean = event.revealedVenue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    return clean.isEmpty ? nil : clean
}

private func resolvedEventDates(for event: MyceliumEventItem) -> (start: Date, end: Date) {
    let nowS = UInt64(max(0, Date().timeIntervalSince1970))
    let startS = (event.startsUnixS ?? 0) > 0 ? (event.startsUnixS ?? nowS) : nowS
    let endS: UInt64
    if let explicitEnd = event.endsUnixS, explicitEnd > startS {
        endS = explicitEnd
    } else {
        endS = startS + 7_200
    }
    return (
        Date(timeIntervalSince1970: TimeInterval(startS)),
        Date(timeIntervalSince1970: TimeInterval(endS))
    )
}

private func escapeIcsText(_ raw: String) -> String {
    raw
        .replacingOccurrences(of: "\\", with: "\\\\")
        .replacingOccurrences(of: ";", with: "\\;")
        .replacingOccurrences(of: ",", with: "\\,")
        .replacingOccurrences(of: "\r\n", with: "\\n")
        .replacingOccurrences(of: "\n", with: "\\n")
        .replacingOccurrences(of: "\r", with: "\\n")
}

private func formatIcsUtc(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.calendar = Calendar(identifier: .gregorian)
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
    return formatter.string(from: date)
}

private func buildEventIcsContent(event: MyceliumEventItem, unlockedLocation: String?) -> String {
    let dates = resolvedEventDates(for: event)
    var lines: [String] = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Mycelium//Events//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "BEGIN:VEVENT",
        "UID:\(escapeIcsText(event.eventId))@mycelium",
        "DTSTAMP:\(formatIcsUtc(Date()))",
        "DTSTART:\(formatIcsUtc(dates.start))",
        "DTEND:\(formatIcsUtc(dates.end))",
        "SUMMARY:\(escapeIcsText(event.title))",
    ]
    let cleanDesc = event.description.trimmingCharacters(in: .whitespacesAndNewlines)
    if !cleanDesc.isEmpty {
        lines.append("DESCRIPTION:\(escapeIcsText(cleanDesc))")
    }
    if let loc = unlockedLocation?.trimmingCharacters(in: .whitespacesAndNewlines), !loc.isEmpty {
        lines.append("LOCATION:\(escapeIcsText(loc))")
    }
    lines.append("END:VEVENT")
    lines.append("END:VCALENDAR")
    return lines.joined(separator: "\r\n") + "\r\n"
}

#if os(iOS)
private struct EventKitEditorView: UIViewControllerRepresentable {
    let event: MyceliumEventItem
    let unlockedLocation: String?
    let onFinished: (EKEventEditViewAction) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onFinished: onFinished)
    }

    func makeUIViewController(context: Context) -> EKEventEditViewController {
        let controller = EKEventEditViewController()
        let eventStore = EKEventStore()
        let ekEvent = EKEvent(eventStore: eventStore)
        let dates = resolvedEventDates(for: event)
        ekEvent.title = event.title
        ekEvent.startDate = dates.start
        ekEvent.endDate = dates.end
        let cleanDesc = event.description.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanDesc.isEmpty {
            ekEvent.notes = cleanDesc
        }
        if let loc = unlockedLocation?.trimmingCharacters(in: .whitespacesAndNewlines), !loc.isEmpty {
            ekEvent.location = loc
        }
        ekEvent.calendar = eventStore.defaultCalendarForNewEvents
        controller.eventStore = eventStore
        controller.event = ekEvent
        controller.editViewDelegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ uiViewController: EKEventEditViewController, context: Context) {}

    final class Coordinator: NSObject, EKEventEditViewDelegate {
        let onFinished: (EKEventEditViewAction) -> Void

        init(onFinished: @escaping (EKEventEditViewAction) -> Void) {
            self.onFinished = onFinished
        }

        func eventEditViewController(_ controller: EKEventEditViewController, didCompleteWith action: EKEventEditViewAction) {
            onFinished(action)
        }
    }
}
#endif

private struct GoingGatedEventCard: View {
    let event: MyceliumEventItem, bannerIndex: Int, isHighlighted: Bool, isUnlockingVenue: Bool, shareText: String, palette: MyceliumPalette
    let onSelectRsvp: (EventRsvpChoice) -> Void
    let onOpenEventChat: () -> Void
    let onOpenDirections: (String, @escaping () -> Void) -> Void
    let onCopyAddress: (String) -> Void
    let onAddToCalendar: () -> Void
    let onOpenProfile: (String, String, String, String?, String) -> Void
    let onOpenMention: (MyceliumBodySpan) -> Void
    let onInvite: () -> Void
    let onShowCheckinQr: () -> Void
    let onScanCheckin: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    @State private var isDeclinedExpanded: Bool = false
    @State private var addressCopied: Bool = false

    private var isDeclined: Bool {
        event.myRsvp == .notGoing && !event.isHost && !event.isDeleted
    }

    private var formattedStartsLabel: String {
        formatLocalEventTime(startsUnixS: event.startsUnixS, fallback: event.startsLabel)
    }

    private var deadlineLabel: String? {
        guard event.rsvpDeadlineMode != "none" else { return nil }
        if event.deadlinePassed {
            return "RSVP deadline passed"
        }
        if let deadlineUnix = event.rsvpDeadlineUnixS, deadlineUnix > 0 {
            let formatted = formatLocalEventTime(startsUnixS: deadlineUnix, fallback: "")
            return formatted.isEmpty ? nil : "RSVP by \(formatted)"
        }
        return nil
    }

    var body: some View {
        Group {
            if isDeclined && !isDeclinedExpanded && !isHighlighted {
                Button {
                    withAnimation(.easeInOut(duration: 0.2)) {
                        isDeclinedExpanded = true
                    }
                } label: {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.title)
                                .font(.system(size: 14.5, weight: .semibold))
                                .foregroundStyle(palette.inkSecondary)
                                .lineLimit(1)
                            Text("\(formattedStartsLabel) · Not going")
                                .font(.system(size: 12))
                                .foregroundStyle(palette.inkTertiary)
                                .lineLimit(1)
                        }
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.inkTertiary)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
            } else {
                fullEventCard
            }
        }
        .onChange(of: event.myRsvp) { nextRsvp in
            if nextRsvp == .notGoing {
                isDeclinedExpanded = false
            }
        }
    }

    private var fullEventCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .center, spacing: 8) {
                    Text(event.isEdited && !event.isDeleted ? "\(formattedStartsLabel) · Edited" : formattedStartsLabel).font(.system(size: 11.5, weight: .bold)).foregroundStyle(Color.white)
                        .padding(.horizontal, 10).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                    if !event.isDeleted {
                        if let groupTitle = event.parentGroupTitle, !groupTitle.isEmpty {
                            Label(groupTitle, systemImage: "person.3.fill")
                                .font(.system(size: 11, weight: .bold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 9).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                                .lineLimit(1)
                        } else if event.parentGroupId != nil {
                            Label("Group Event", systemImage: "person.3.fill")
                                .font(.system(size: 11, weight: .bold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 9).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                        }
                        if event.isLocal {
                            Label("Local", systemImage: "wave.3.right")
                                .font(.system(size: 11, weight: .bold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 9).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                        }
                    }
                    Spacer(minLength: 4)
                    if isDeclined && isDeclinedExpanded {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                isDeclinedExpanded = false
                            }
                        } label: {
                            Label("Collapse", systemImage: "chevron.up")
                                .font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 10).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                        }.buttonStyle(.plain)
                    }
                    if event.canEdit && !event.isDeleted {
                        Button(action: onEdit) {
                            Label("Edit", systemImage: "pencil")
                                .font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 10).padding(.vertical, 4).background(Capsule().fill(Color.white.opacity(0.22)))
                        }.buttonStyle(.plain)
                    }
                    if event.canDelete && !event.isDeleted {
                        Button(role: .destructive, action: onDelete) {
                            Label("Delete", systemImage: "trash")
                                .font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.white)
                                .padding(.horizontal, 10).padding(.vertical, 4).background(Capsule().fill(Color.red.opacity(0.38)))
                        }.buttonStyle(.plain)
                    }
                }
                Text(event.title).font(.system(size: 20, weight: .bold)).foregroundStyle(Color.white)
                if !event.isDeleted {
                    HStack(spacing: 4) {
                        Text("Hosted by").font(.system(size: 13)).foregroundStyle(Color.white.opacity(0.9))
                        Button {
                            onOpenProfile(event.hostPeerId, event.hostHandle, event.hostDisplayName, nil, event.hostRootId)
                        } label: {
                            Text(event.hostDisplayName)
                                .font(.system(size: 13, weight: .bold))
                                .underline()
                                .foregroundStyle(Color.white)
                        }.buttonStyle(.plain)
                        Text("· \(event.goingCount) going\(event.maybeCount > 0 ? " · \(event.maybeCount) maybe" : "")")
                            .font(.system(size: 13)).foregroundStyle(Color.white.opacity(0.9))
                            .lineLimit(1)
                    }
                }
            }.padding(18).frame(maxWidth: .infinity, alignment: .leading).background(MyceliumPalette.eventBannerGradient(index: bannerIndex))

            VStack(alignment: .leading, spacing: 12) {
                if event.isDeleted {
                    Text("Event deleted")
                        .font(.system(size: 15))
                        .italic()
                        .foregroundStyle(palette.inkSecondary)
                } else {
                    if !event.description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        MentionRichTextView(
                            spans: event.descriptionSpans,
                            fallbackText: event.description,
                            font: .system(size: 15),
                            textColor: palette.inkPrimary,
                            mentionColor: palette.brandPrimary,
                            onSelectMention: onOpenMention
                        )
                    }

                    if let deadlineText = deadlineLabel {
                        HStack(spacing: 6) {
                            Image(systemName: event.deadlinePassed ? "clock.badge.exclamationmark" : "clock")
                                .font(.system(size: 12.5, weight: .semibold))
                            Text(deadlineText)
                                .font(.system(size: 12.5, weight: .semibold))
                        }
                        .foregroundStyle(event.deadlinePassed ? palette.inkSecondary : palette.brandPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(Capsule().fill(event.deadlinePassed ? palette.subtle : palette.brandTint))
                    }

                    if let address = unlockedVenue(for: event) {
                        Button {
                            onOpenDirections(address) {
                                addressCopied = true
                                Task { @MainActor in
                                    try? await Task.sleep(nanoseconds: 1_800_000_000)
                                    addressCopied = false
                                }
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: addressCopied ? "checkmark.circle.fill" : "mappin.and.ellipse")
                                    .foregroundStyle(palette.addressUnlockedInk)
                                Text(address)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(palette.addressUnlockedInk)
                                    .multilineTextAlignment(.leading)
                                Spacer(minLength: 6)
                                Text(addressCopied ? "Copied" : "Directions")
                                    .font(.system(size: 13, weight: .bold))
                                    .foregroundStyle(palette.addressUnlockedInk)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 14).fill(palette.addressUnlockedBg))
                            .contentShape(RoundedRectangle(cornerRadius: 14))
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button {
                                onCopyAddress(address)
                                addressCopied = true
                                Task { @MainActor in
                                    try? await Task.sleep(nanoseconds: 1_800_000_000)
                                    addressCopied = false
                                }
                            } label: {
                                Label("Copy Address", systemImage: "doc.on.doc")
                            }
                        }
                        .accessibilityLabel("Open \(address) in Maps")
                    } else if isUnlockingVenue || (event.myRsvp == .going && !event.isHost) {
                        HStack(spacing: 8) {
                            ProgressView()
                                .controlSize(.small)
                                .tint(palette.addressUnlockedInk)
                            Text("Unlocking address…")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(palette.addressUnlockedInk)
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                        .background(RoundedRectangle(cornerRadius: 14).fill(palette.addressUnlockedBg.opacity(0.65)))
                    } else {
                        HStack(spacing: 8) {
                            Image(systemName: "mappin.circle").foregroundStyle(palette.inkSecondary)
                            Text(event.isHost ? "Address saved for Going guests" : "RSVP \"Going\" to see the address").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkSecondary)
                            Spacer()
                        }.padding(.horizontal, 12).padding(.vertical, 10).background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                    }

                    if event.isHost {
                        HStack(spacing: 6) {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 13.5))
                                .foregroundStyle(palette.repostEmerald)
                            Text("You're hosting · Going")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(palette.inkPrimary)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(Capsule().fill(palette.subtle))
                    } else if !event.isHost && event.showRsvpChoices {
                        HStack(spacing: 8) {
                            ForEach(EventRsvpChoice.allCases, id: \.rawValue) { choice in
                                let isSelected = (event.myRsvp == choice)
                                let isDisabled = (choice == .maybe) && (event.deadlinePassed || !event.canRsvpMaybe)
                                Button {
                                    guard !isDisabled else { return }
                                    withAnimation(.easeInOut(duration: 0.2)) { onSelectRsvp(choice) }
                                } label: {
                                    HStack(spacing: 4) {
                                        if isSelected { Image(systemName: "checkmark").font(.system(size: 12, weight: .bold)) }
                                        Text(choice.pillLabel).font(.system(size: 13, weight: .semibold))
                                    }
                                    .foregroundStyle(isSelected ? Color.white : (isDisabled ? palette.inkTertiary : palette.inkPrimary))
                                    .frame(maxWidth: .infinity, minHeight: max(38, MyceliumTokens.minHitTarget))
                                    .background(Capsule().fill(isSelected ? palette.brandPrimary : palette.subtle))
                                    .overlay(Capsule().stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
                                    .opacity(isDisabled ? 0.5 : 1.0)
                                }
                                .buttonStyle(.plain)
                                .disabled(isDisabled)
                            }
                        }
                    }

                    if event.checkinEnabled {
                        HStack(spacing: 8) {
                            HStack(spacing: 5) {
                                Image(systemName: "checkmark.seal.fill")
                                    .font(.system(size: 12.5, weight: .semibold))
                                Text("\(event.checkedInCount) checked in")
                                    .font(.system(size: 12.5, weight: .semibold))
                            }
                            .foregroundStyle(palette.repostEmerald)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(palette.repostEmerald.opacity(0.14)))

                            if event.myCheckedIn {
                                HStack(spacing: 4) {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 12.5, weight: .semibold))
                                    Text("Checked in")
                                        .font(.system(size: 12.5, weight: .bold))
                                }
                                .foregroundStyle(Color.white)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(Capsule().fill(palette.repostEmerald))
                            }
                            Spacer(minLength: 0)
                        }
                    }

                    attendeeListsSection

                    HStack(spacing: 8) {
                        Button(action: onAddToCalendar) {
                            HStack(spacing: 6) {
                                Image(systemName: "calendar.badge.plus").font(.system(size: 14.5))
                                Text("Add to Calendar").font(.system(size: 13.5, weight: .semibold)).lineLimit(1)
                            }
                            .foregroundStyle(palette.inkPrimary)
                            .frame(maxWidth: .infinity, minHeight: 40)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain)

                        if event.canInvite && (event.parentGroupId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Button(action: onInvite) {
                                HStack(spacing: 6) {
                                    Image(systemName: "person.badge.plus").font(.system(size: 14.5))
                                    Text("Invite").font(.system(size: 13.5, weight: .semibold)).lineLimit(1)
                                }
                                .foregroundStyle(palette.brandPrimary)
                                .frame(maxWidth: .infinity, minHeight: 40)
                                .background(Capsule().fill(palette.brandTint))
                            }.buttonStyle(.plain)
                        }

                        if !event.isDeleted && !shareText.isEmpty {
                            ShareLink(item: shareText) {
                                HStack(spacing: 5) {
                                    Image(systemName: "square.and.arrow.up").font(.system(size: 13.5, weight: .semibold))
                                    Text("Share").font(.system(size: 13.5, weight: .semibold)).lineLimit(1)
                                }
                                .foregroundStyle(palette.inkPrimary)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 40)
                                .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Share \(event.title)")
                        }
                    }

                    if event.checkinEnabled && event.isHost {
                        Button(action: onShowCheckinQr) {
                            HStack(spacing: 8) {
                                Image(systemName: "qrcode").font(.system(size: 15, weight: .semibold))
                                Text("Check-In QR").font(.system(size: 14, weight: .semibold))
                            }
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 40)
                            .background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                    } else if event.checkinEnabled && !event.isHost && !event.myCheckedIn {
                        Button(action: onScanCheckin) {
                            HStack(spacing: 8) {
                                Image(systemName: "qrcode.viewfinder").font(.system(size: 15, weight: .semibold))
                                Text("Check In").font(.system(size: 14, weight: .semibold))
                            }
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 40)
                            .background(Capsule().fill(palette.repostEmerald))
                        }.buttonStyle(.plain)
                    }

                    if event.isEventChatMember {
                        Button(action: onOpenEventChat) {
                            HStack(spacing: 8) {
                                Image(systemName: "bubble.right").font(.system(size: 15))
                                Text("Event Chat").font(.system(size: 14, weight: .semibold))
                            }
                            .foregroundStyle(palette.inkPrimary)
                            .frame(maxWidth: .infinity, minHeight: 40)
                            .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain)
                    }
                }
            }.padding(16)
        }
        .background(palette.elevated)
        .clipShape(RoundedRectangle(cornerRadius: 20))
        .overlay(
            RoundedRectangle(cornerRadius: 20)
                .stroke(isHighlighted ? palette.brandPrimary : palette.hairline, lineWidth: isHighlighted ? 2.5 : 1)
        )
    }

    @ViewBuilder
    private var attendeeListsSection: some View {
        let hasAnyAttendees = (event.checkinEnabled && !event.checkedInAttendees.isEmpty)
            || !event.goingAttendees.isEmpty
            || (!event.deadlinePassed && !event.maybeAttendees.isEmpty)
            || !event.notGoingAttendees.isEmpty
            || !event.invitedAttendees.isEmpty
        if hasAnyAttendees {
            VStack(alignment: .leading, spacing: 8) {
                if event.checkinEnabled && !event.checkedInAttendees.isEmpty {
                    attendeeGroupRow(title: "Checked In", attendees: event.checkedInAttendees, tint: palette.repostEmerald)
                }
                if !event.goingAttendees.isEmpty {
                    attendeeGroupRow(title: "Going", attendees: event.goingAttendees, tint: palette.repostEmerald)
                }
                if !event.deadlinePassed && !event.maybeAttendees.isEmpty {
                    attendeeGroupRow(title: "Maybe", attendees: event.maybeAttendees, tint: palette.brandPrimary)
                }
                if !event.notGoingAttendees.isEmpty {
                    attendeeGroupRow(title: "Not going", attendees: event.notGoingAttendees, tint: palette.inkSecondary)
                }
                if !event.invitedAttendees.isEmpty {
                    attendeeGroupRow(title: "Invited", attendees: event.invitedAttendees, tint: palette.inkTertiary)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
        }
    }

    private func attendeeGroupRow(title: String, attendees: [MyceliumEventAttendee], tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 5) {
                Circle().fill(tint).frame(width: 7, height: 7)
                Text("\(title) (\(attendees.count))")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(palette.inkSecondary)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(attendees) { att in
                        Button {
                            onOpenProfile(att.peerId, att.handle, att.displayName, att.avatarDataUrl, att.rootId)
                        } label: {
                            HStack(spacing: 6) {
                                MyceliumAvatarView(name: att.displayName, dataUrl: att.avatarDataUrl, colorHex: att.avatarColorHex, rootId: att.rootId, size: 22, showOnlineDot: att.isOnline, palette: palette)
                                Text(att.displayName)
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                    .lineLimit(1)
                                if att.isHost {
                                    Text("Host")
                                        .font(.system(size: 10.5, weight: .bold))
                                        .foregroundStyle(palette.brandPrimary)
                                } else if att.isMe {
                                    Text("You")
                                        .font(.system(size: 10.5, weight: .bold))
                                        .foregroundStyle(palette.brandPrimary)
                                }
                                if !att.isHost && att.canInvite {
                                    Text("Can invite")
                                        .font(.system(size: 10.5, weight: .bold))
                                        .foregroundStyle(palette.brandPrimary)
                                }
                                if att.checkedIn && title != "Checked In" {
                                    Image(systemName: "checkmark.seal.fill")
                                        .font(.system(size: 11))
                                        .foregroundStyle(palette.repostEmerald)
                                }
                                if att.status.lowercased() == "invited" {
                                    let isDelivered = att.inviteDelivered || att.deliveryStatus == "received"
                                    Text(isDelivered ? "✓✓ Delivered" : "✓ Sent")
                                        .font(.system(size: 10.5, weight: isDelivered ? .semibold : .medium))
                                        .foregroundStyle(isDelivered ? palette.repostEmerald : palette.inkTertiary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(
                                            Capsule().fill(isDelivered ? palette.repostEmerald.opacity(0.14) : palette.subtle)
                                        )
                                }
                            }
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .background(Capsule().fill(palette.canvas))
                            .overlay(Capsule().stroke(palette.hairline, lineWidth: 1))
                        }.buttonStyle(.plain)
                    }
                }
            }
        }
    }
}

private enum EventDeadlineModeOption: String, CaseIterable, Identifiable {
    case relative = "relative"
    case absolute = "absolute"
    case none = "none"
    var id: String { rawValue }
    var label: String {
        switch self {
        case .relative: return "Relative to start"
        case .absolute: return "Specific time"
        case .none: return "No deadline"
        }
    }
    static func fromWire(_ raw: String) -> EventDeadlineModeOption {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "relative": return .relative
        case "absolute": return .absolute
        default: return .none
        }
    }
}

private struct RelativeDeadlinePreset: Identifiable, Hashable {
    let seconds: UInt64
    let label: String
    var id: UInt64 { seconds }
}

private let standardRelativeDeadlinePresets: [RelativeDeadlinePreset] = [
    RelativeDeadlinePreset(seconds: 0, label: "At start time"),
    RelativeDeadlinePreset(seconds: 1_800, label: "30 minutes before"),
    RelativeDeadlinePreset(seconds: 3_600, label: "1 hour before"),
    RelativeDeadlinePreset(seconds: 7_200, label: "2 hours before"),
    RelativeDeadlinePreset(seconds: 21_600, label: "6 hours before"),
    RelativeDeadlinePreset(seconds: 86_400, label: "1 day before"),
    RelativeDeadlinePreset(seconds: 172_800, label: "2 days before"),
    RelativeDeadlinePreset(seconds: 604_800, label: "1 week before"),
]

private func smartDefaultRelativeOffset(for startsDate: Date) -> UInt64? {
    let leadS = Int64(startsDate.timeIntervalSinceNow)
    if leadS > 86_400 + 3_600 { return 86_400 }
    if leadS > 7_200 { return 3_600 }
    if leadS > 2_400 { return 1_800 }
    if leadS > 0 { return 0 }
    return nil
}

private func epochMinute(_ date: Date) -> Int64 {
    Int64(floor(date.timeIntervalSince1970 / 60.0))
}

private func epochMinute(unixS: UInt64) -> Int64 {
    Int64(unixS / 60)
}

private func presetsIncluding(customSeconds: UInt64) -> [RelativeDeadlinePreset] {
    if standardRelativeDeadlinePresets.contains(where: { $0.seconds == customSeconds }) {
        return standardRelativeDeadlinePresets
    }
    let hours = customSeconds / 3_600
    let mins = (customSeconds % 3_600) / 60
    let label: String
    if hours > 0 && mins == 0 {
        label = hours == 1 ? "1 hour before" : "\(hours) hours before"
    } else if hours > 0 {
        label = "\(hours)h \(mins)m before"
    } else {
        label = "\(max(1, customSeconds / 60)) minutes before"
    }
    return (standardRelativeDeadlinePresets + [RelativeDeadlinePreset(seconds: customSeconds, label: label)])
        .sorted { $0.seconds < $1.seconds }
}

private func defaultEventStartDate() -> Date {
    var calendar = Calendar.current
    calendar.timeZone = TimeZone.current
    let now = Date()
    let tomorrow = calendar.date(byAdding: .day, value: 1, to: now) ?? now.addingTimeInterval(86_400)
    return calendar.date(bySettingHour: 19, minute: 0, second: 0, of: tomorrow) ?? tomorrow
}

struct CreateEventSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var title = ""
    @State private var referenceNow = Date()
    @State private var startsDate: Date
    @State private var description = ""
    @State private var streetAddress = ""
    @State private var deadlineMode: EventDeadlineModeOption
    @State private var relativeOffsetS: UInt64
    @State private var absoluteDeadlineDate: Date
    @State private var selectedInviteeIds: Set<String> = []
    @State private var canInviteIds: Set<String> = []
    @State private var isDeadlineExpanded = false
    @State private var audienceChoice: String // "friends" | "local" | "group:<id>"
    @State private var checkinEnabled = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var availableRelativePresets: [RelativeDeadlinePreset] {
        let now = Date()
        return presetsIncluding(customSeconds: relativeOffsetS).filter { preset in
            startsDate.addingTimeInterval(-TimeInterval(preset.seconds)) > now
        }
    }
    private var validationError: String? {
        let now = Date()
        if startsDate <= now {
            return "Start time must be in the future."
        }
        switch deadlineMode {
        case .none:
            return nil
        case .relative:
            if startsDate.addingTimeInterval(-TimeInterval(relativeOffsetS)) <= now {
                return "RSVP deadline must be in the future."
            }
            return nil
        case .absolute:
            if absoluteDeadlineDate <= now {
                return "RSVP deadline must be in the future."
            }
            if absoluteDeadlineDate > startsDate {
                return "RSVP deadline must be on or before the start time."
            }
            return nil
        }
    }
    private var deadlineSummaryLabel: String {
        switch deadlineMode {
        case .none: return "No deadline"
        case .relative:
            return presetsIncluding(customSeconds: relativeOffsetS)
                .first(where: { $0.seconds == relativeOffsetS })?.label ?? "Relative"
        case .absolute:
            return formatLocalEventTime(startsUnixS: UInt64(max(0, absoluteDeadlineDate.timeIntervalSince1970)), fallback: "Specific time")
        }
    }
    private var friendList: [MyceliumFriend] {
        store.friends.filter(\.isFriend).sorted {
            $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }

    init(initialGroupId: String? = nil) {
        let initialStart = defaultEventStartDate()
        _startsDate = State(initialValue: initialStart)
        if let gid = initialGroupId?.trimmingCharacters(in: .whitespacesAndNewlines), !gid.isEmpty {
            _audienceChoice = State(initialValue: "group:\(gid)")
        } else {
            _audienceChoice = State(initialValue: "friends")
        }
        if let initialOffset = smartDefaultRelativeOffset(for: initialStart) {
            _deadlineMode = State(initialValue: .relative)
            _relativeOffsetS = State(initialValue: initialOffset)
            _absoluteDeadlineDate = State(initialValue: initialStart.addingTimeInterval(-TimeInterval(initialOffset)))
        } else {
            _deadlineMode = State(initialValue: .none)
            _relativeOffsetS = State(initialValue: 0)
            _absoluteDeadlineDate = State(initialValue: max(Date(), initialStart))
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Event Details") {
                    TextField("Taco Night & Board Games", text: $title)
                    DatePicker("When", selection: $startsDate, in: referenceNow..., displayedComponents: [.date, .hourAndMinute])
                        .onChange(of: startsDate) { nextStart in
                            let now = Date()
                            if deadlineMode == .relative,
                               nextStart.addingTimeInterval(-TimeInterval(relativeOffsetS)) <= now {
                                if let smart = smartDefaultRelativeOffset(for: nextStart) {
                                    relativeOffsetS = smart
                                } else {
                                    deadlineMode = .none
                                }
                            }
                            if absoluteDeadlineDate > nextStart {
                                if let smart = smartDefaultRelativeOffset(for: nextStart) {
                                    absoluteDeadlineDate = max(now, nextStart.addingTimeInterval(-TimeInterval(smart)))
                                } else {
                                    absoluteDeadlineDate = max(now, nextStart)
                                }
                            }
                        }
                    TextField("What to know or bring (optional)", text: $description, axis: .vertical)
                    MentionAutocompleteBar(text: $description, friends: store.friends, palette: palette)
                        .listRowInsets(EdgeInsets())
                }
                Section("Address") {
                    TextField("742 Evergreen Terrace, Apt 3B", text: $streetAddress)
                }
                Section("Venue Check-In") {
                    Toggle("Enable venue QR check-in", isOn: $checkinEnabled)
                        .tint(palette.brandPrimary)
                }
                if !store.groups.isEmpty || store.localBoardOptedIn {
                    Section("Who can see this event") {
                        Picker("Audience", selection: $audienceChoice) {
                            Text("Friends").tag("friends")
                            ForEach(store.groups) { grp in
                                Label(grp.title, systemImage: "person.3.fill").tag("group:\(grp.id)")
                            }
                            if store.localBoardOptedIn {
                                Label("Local board", systemImage: "wave.3.right").tag("local")
                            }
                        }
                    }
                }
                Section {
                    DisclosureGroup(isExpanded: $isDeadlineExpanded) {
                        Picker("Deadline", selection: $deadlineMode) {
                            ForEach(EventDeadlineModeOption.allCases) { opt in
                                Text(opt.label).tag(opt)
                            }
                        }
                        .onChange(of: deadlineMode) { nextMode in
                            if nextMode == .relative,
                               startsDate.addingTimeInterval(-TimeInterval(relativeOffsetS)) <= Date(),
                               let smart = smartDefaultRelativeOffset(for: startsDate) {
                                relativeOffsetS = smart
                            } else if nextMode == .absolute {
                                let now = Date()
                                if absoluteDeadlineDate < now || absoluteDeadlineDate > startsDate {
                                    absoluteDeadlineDate = max(now, startsDate)
                                }
                            }
                        }
                        if deadlineMode == .relative {
                            let presets = availableRelativePresets
                            if presets.isEmpty {
                                Text("This start time is too soon for a relative deadline. Choose \"No deadline\" or a later time.")
                                    .font(.system(size: 13))
                                    .foregroundStyle(palette.likeRose)
                            } else {
                                Picker("Closes", selection: $relativeOffsetS) {
                                    ForEach(presets) { preset in
                                        Text(preset.label).tag(preset.seconds)
                                    }
                                }
                            }
                        } else if deadlineMode == .absolute {
                            DatePicker(
                                "Deadline",
                                selection: $absoluteDeadlineDate,
                                in: referenceNow...max(referenceNow, startsDate),
                                displayedComponents: [.date, .hourAndMinute]
                            )
                        }
                    } label: {
                        HStack {
                            Text("RSVP Deadline")
                            Spacer()
                            Text(deadlineSummaryLabel)
                                .font(.system(size: 13.5))
                                .foregroundStyle(palette.inkSecondary)
                        }
                    }
                    if let error = validationError {
                        Text(error)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(palette.likeRose)
                    }
                }
                if audienceChoice == "friends" {
                    Section("Invite Friends (Optional)") {
                        if friendList.isEmpty {
                            Text("You can invite friends after connecting with them.")
                                .font(.system(size: 13.5))
                                .foregroundStyle(palette.inkSecondary)
                        } else {
                            ForEach(friendList) { friend in
                                let isSelected = selectedInviteeIds.contains(friend.id)
                                VStack(alignment: .leading, spacing: 6) {
                                    Button {
                                        if isSelected {
                                            selectedInviteeIds.remove(friend.id)
                                            canInviteIds.remove(friend.id)
                                        } else {
                                            selectedInviteeIds.insert(friend.id)
                                        }
                                    } label: {
                                        HStack(spacing: 10) {
                                            MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 32, showOnlineDot: friend.isOnline, palette: palette)
                                            VStack(alignment: .leading, spacing: 1) {
                                                Text(friend.displayName).font(.system(size: 14.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                                MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 12.5))
                                            }
                                            Spacer()
                                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                                .font(.system(size: 20))
                                                .foregroundStyle(isSelected ? palette.brandPrimary : palette.inkTertiary)
                                        }
                                    }.buttonStyle(.plain)
                                    if isSelected {
                                        Toggle(
                                            "Can invite others",
                                            isOn: Binding(
                                                get: { canInviteIds.contains(friend.id) },
                                                set: { enabled in
                                                    if enabled { canInviteIds.insert(friend.id) } else { canInviteIds.remove(friend.id) }
                                                }
                                            )
                                        )
                                        .font(.system(size: 13))
                                        .tint(palette.brandPrimary)
                                        .padding(.leading, 42)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }
                } else if audienceChoice == "local" {
                    Section("Local Board") {
                        Text("Visible to nearby people who turned on the Local board.")
                            .font(.system(size: 13.5))
                            .foregroundStyle(palette.inkSecondary)
                    }
                } else if audienceChoice.hasPrefix("group:") {
                    let gid = String(audienceChoice.dropFirst(6))
                    let gTitle = store.groups.first(where: { $0.id == gid })?.title ?? "this group"
                    Section("Group Event") {
                        Text("All active members of \(gTitle) will automatically see this event.")
                            .font(.system(size: 13.5))
                            .foregroundStyle(palette.inkSecondary)
                    }
                }
            }
            .navigationTitle("Create Event")
            .background(palette.elevated)
            .onAppear { referenceNow = Date() }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") {
                        guard validationError == nil else { return }
                        let t = title
                        let d = description
                        let unixS = UInt64(max(0, startsDate.timeIntervalSince1970))
                        let label = formatLocalEventTime(startsUnixS: unixS, fallback: "Upcoming")
                        let a = streetAddress
                        let modeStr = deadlineMode.rawValue
                        let offsetOpt: UInt64? = deadlineMode == .relative ? min(relativeOffsetS, unixS) : nil
                        let absOpt: UInt64? = deadlineMode == .absolute ? UInt64(max(0, absoluteDeadlineDate.timeIntervalSince1970)) : nil
                        let chosenInvitees: [(peerId: String, handle: String, canInvite: Bool)] = audienceChoice == "friends"
                            ? friendList
                                .filter { selectedInviteeIds.contains($0.id) }
                                .map { (peerId: $0.id, handle: $0.handle, canInvite: canInviteIds.contains($0.id)) }
                            : []
                        let isLocalEvent = (audienceChoice == "local")
                        let parentGroupId: String? = audienceChoice.hasPrefix("group:") ? String(audienceChoice.dropFirst(6)) : nil
                        let enableCheckin = checkinEnabled
                        dismiss()
                        Task {
                            await store.createEvent(
                                title: t,
                                description: d,
                                startsUnixS: unixS,
                                startsLabel: label,
                                address: a,
                                invitees: chosenInvitees,
                                rsvpDeadlineMode: modeStr,
                                rsvpDeadlineOffsetS: offsetOpt,
                                rsvpDeadlineUnixS: absOpt,
                                parentGroupId: parentGroupId,
                                isLocal: isLocalEvent,
                                checkinEnabled: enableCheckin
                            )
                        }
                    }.disabled(
                        title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || streetAddress.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            || validationError != nil
                    )
                }
            }
        }
    }
}

private struct EditEventSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let event: MyceliumEventItem
    private let originalStartsDate: Date
    private let originalDeadlineMode: EventDeadlineModeOption
    private let originalRelativeOffsetS: UInt64
    private let originalAbsoluteDeadlineDate: Date?
    @State private var referenceNow = Date()
    @State private var title: String
    @State private var startsDate: Date
    @State private var description: String
    @State private var location: String
    @State private var deadlineMode: EventDeadlineModeOption
    @State private var relativeOffsetS: UInt64
    @State private var absoluteDeadlineDate: Date
    @State private var isDeadlineExpanded = false
    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var startsDateChanged: Bool {
        epochMinute(startsDate) != epochMinute(originalStartsDate)
    }
    private var deadlineChanged: Bool {
        if deadlineMode != originalDeadlineMode { return true }
        switch deadlineMode {
        case .none:
            return false
        case .relative:
            return relativeOffsetS != originalRelativeOffsetS || startsDateChanged
        case .absolute:
            guard let origAbs = originalAbsoluteDeadlineDate else { return true }
            return epochMinute(absoluteDeadlineDate) != epochMinute(origAbs)
        }
    }
    private var availableRelativePresets: [RelativeDeadlinePreset] {
        let all = presetsIncluding(customSeconds: relativeOffsetS)
        guard deadlineChanged || startsDateChanged else { return all }
        let now = Date()
        return all.filter { preset in
            preset.seconds == originalRelativeOffsetS && !startsDateChanged
                ? true
                : startsDate.addingTimeInterval(-TimeInterval(preset.seconds)) > now
        }
    }
    private var validationError: String? {
        let now = Date()
        if startsDateChanged && startsDate <= now {
            return "Start time must be in the future."
        }
        if deadlineChanged {
            switch deadlineMode {
            case .none:
                break
            case .relative:
                if startsDate.addingTimeInterval(-TimeInterval(relativeOffsetS)) <= now {
                    return "RSVP deadline must be in the future."
                }
            case .absolute:
                if absoluteDeadlineDate <= now {
                    return "RSVP deadline must be in the future."
                }
                if absoluteDeadlineDate > startsDate {
                    return "RSVP deadline must be on or before the start time."
                }
            }
        } else if startsDateChanged && deadlineMode == .absolute && absoluteDeadlineDate > startsDate {
            return "RSVP deadline must be on or before the start time."
        }
        return nil
    }
    private var deadlineSummaryLabel: String {
        switch deadlineMode {
        case .none: return "No deadline"
        case .relative:
            return presetsIncluding(customSeconds: relativeOffsetS)
                .first(where: { $0.seconds == relativeOffsetS })?.label ?? "Relative"
        case .absolute:
            return formatLocalEventTime(startsUnixS: UInt64(max(0, absoluteDeadlineDate.timeIntervalSince1970)), fallback: "Specific time")
        }
    }

    init(event: MyceliumEventItem) {
        self.event = event
        _title = State(initialValue: event.title)
        let initialDate: Date
        if let unixS = event.startsUnixS, unixS > 0 {
            initialDate = Date(timeIntervalSince1970: TimeInterval(unixS))
        } else {
            initialDate = defaultEventStartDate()
        }
        self.originalStartsDate = initialDate
        _startsDate = State(initialValue: initialDate)
        _description = State(initialValue: event.description)
        _location = State(initialValue: event.revealedVenue ?? "")
        let initialMode = EventDeadlineModeOption.fromWire(event.rsvpDeadlineMode)
        self.originalDeadlineMode = initialMode
        _deadlineMode = State(initialValue: initialMode)
        let initialOffset: UInt64
        if initialMode == .relative {
            initialOffset = event.rsvpDeadlineOffsetS
        } else {
            initialOffset = event.rsvpDeadlineOffsetS > 0 ? event.rsvpDeadlineOffsetS : (smartDefaultRelativeOffset(for: initialDate) ?? 0)
        }
        self.originalRelativeOffsetS = initialOffset
        _relativeOffsetS = State(initialValue: initialOffset)
        if let deadlineUnix = event.rsvpDeadlineUnixS, deadlineUnix > 0 {
            let d = Date(timeIntervalSince1970: TimeInterval(deadlineUnix))
            self.originalAbsoluteDeadlineDate = d
            _absoluteDeadlineDate = State(initialValue: d)
        } else {
            self.originalAbsoluteDeadlineDate = nil
            _absoluteDeadlineDate = State(initialValue: initialDate.addingTimeInterval(-TimeInterval(initialOffset)))
        }
    }

    var body: some View {
        let startMinBound = min(originalStartsDate, referenceNow)
        let absMinBound = min(originalAbsoluteDeadlineDate ?? referenceNow, referenceNow)
        NavigationStack {
            Form {
                Section("Event Details") {
                    TextField("Event title", text: $title)
                    DatePicker("When", selection: $startsDate, in: startMinBound..., displayedComponents: [.date, .hourAndMinute])
                        .onChange(of: startsDate) { nextStart in
                            if deadlineMode == .relative,
                               nextStart.addingTimeInterval(-TimeInterval(relativeOffsetS)) <= Date(),
                               epochMinute(nextStart) != epochMinute(originalStartsDate) {
                                if let smart = smartDefaultRelativeOffset(for: nextStart) {
                                    relativeOffsetS = smart
                                } else {
                                    deadlineMode = .none
                                }
                            }
                        }
                    TextField("What to know or bring (optional)", text: $description, axis: .vertical)
                    MentionAutocompleteBar(text: $description, friends: store.friends, palette: palette)
                        .listRowInsets(EdgeInsets())
                }
                Section("Address") {
                    TextField("Location", text: $location)
                }
                Section {
                    DisclosureGroup(isExpanded: $isDeadlineExpanded) {
                        Picker("Deadline", selection: $deadlineMode) {
                            ForEach(EventDeadlineModeOption.allCases) { opt in
                                Text(opt.label).tag(opt)
                            }
                        }
                        if deadlineMode == .relative {
                            let presets = availableRelativePresets
                            if presets.isEmpty {
                                Text("This start time is too soon for a relative deadline. Choose \"No deadline\" or a later time.")
                                    .font(.system(size: 13))
                                    .foregroundStyle(palette.likeRose)
                            } else {
                                Picker("Closes", selection: $relativeOffsetS) {
                                    ForEach(presets) { preset in
                                        Text(preset.label).tag(preset.seconds)
                                    }
                                }
                            }
                        } else if deadlineMode == .absolute {
                            DatePicker(
                                "Deadline",
                                selection: $absoluteDeadlineDate,
                                in: absMinBound...max(absMinBound, startsDate),
                                displayedComponents: [.date, .hourAndMinute]
                            )
                        }
                    } label: {
                        HStack {
                            Text("RSVP Deadline")
                            Spacer()
                            Text(deadlineSummaryLabel)
                                .font(.system(size: 13.5))
                                .foregroundStyle(palette.inkSecondary)
                        }
                    }
                    if let error = validationError {
                        Text(error)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(palette.likeRose)
                    }
                }
            }
            .navigationTitle("Edit Event")
            .background(palette.elevated)
            .onAppear { referenceNow = Date() }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        guard validationError == nil else { return }
                        let t = title
                        let d = description
                        let unixS = UInt64(max(0, startsDate.timeIntervalSince1970))
                        let label = formatLocalEventTime(startsUnixS: unixS, fallback: event.startsLabel)
                        let l = location
                        let modeStr = deadlineMode.rawValue
                        let offsetOpt: UInt64? = deadlineMode == .relative ? min(relativeOffsetS, unixS) : nil
                        let absOpt: UInt64? = deadlineMode == .absolute ? UInt64(max(0, absoluteDeadlineDate.timeIntervalSince1970)) : nil
                        dismiss()
                        Task {
                            await store.editGathering(
                                eventId: event.id,
                                title: t,
                                description: d,
                                startsUnixS: unixS,
                                startsAt: label,
                                location: l,
                                rsvpDeadlineMode: modeStr,
                                rsvpDeadlineOffsetS: offsetOpt,
                                rsvpDeadlineUnixS: absOpt
                            )
                        }
                    }.disabled(title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || validationError != nil)
                }
            }
        }
    }
}

private struct InviteToEventSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let event: MyceliumEventItem

    @State private var selectedIds: Set<String> = []
    @State private var canInviteIds: Set<String> = []
    @State private var isSending = false

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private var eligibleFriends: [MyceliumFriend] {
        let allKnownAttendees = event.attendees
            + event.goingAttendees
            + event.maybeAttendees
            + event.notGoingAttendees
            + event.invitedAttendees
        var existingPeerIds = Set(allKnownAttendees.map(\.peerId).filter { !$0.isEmpty })
        if !event.hostPeerId.isEmpty { existingPeerIds.insert(event.hostPeerId) }
        var existingRootIds = Set(allKnownAttendees.map(\.rootId).filter { !$0.isEmpty })
        if !event.hostRootId.isEmpty { existingRootIds.insert(event.hostRootId) }
        var existingHandles = Set(allKnownAttendees.map { $0.handle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        let hostHandle = event.hostHandle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !hostHandle.isEmpty { existingHandles.insert(hostHandle) }
        return store.friends.filter { friend in
            guard friend.isFriend else { return false }
            if existingPeerIds.contains(friend.id) { return false }
            if !friend.rootId.isEmpty && existingRootIds.contains(friend.rootId) { return false }
            let h = friend.handle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !h.isEmpty && existingHandles.contains(h) { return false }
            return true
        }.sorted {
            $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                if eligibleFriends.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "person.2.fill").font(.system(size: 28)).foregroundStyle(palette.brandPrimary)
                        Text("Everyone's already invited")
                            .font(.system(size: 16, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        Text("All of your friends are already on the guest list for \"\(event.title)\".")
                            .font(.system(size: 13.5)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center)
                    }
                    .padding(24)
                    Spacer()
                } else {
                    ScrollView {
                        LazyVStack(spacing: 8) {
                            ForEach(eligibleFriends) { friend in
                                let isSelected = selectedIds.contains(friend.id)
                                VStack(alignment: .leading, spacing: 8) {
                                    Button {
                                        if isSelected {
                                            selectedIds.remove(friend.id)
                                            canInviteIds.remove(friend.id)
                                        } else {
                                            selectedIds.insert(friend.id)
                                        }
                                    } label: {
                                        HStack(spacing: 10) {
                                            MyceliumAvatarView(name: friend.displayName, dataUrl: friend.avatarDataUrl, colorHex: friend.avatarColorHex, rootId: friend.rootId, size: 38, showOnlineDot: friend.isOnline, palette: palette)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(friend.displayName).font(.system(size: 15, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                                                MyceliumHandleText(handle: friend.handle, shortTag: friend.shortTag).font(.system(size: 13))
                                            }
                                            Spacer()
                                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                                .font(.system(size: 20))
                                                .foregroundStyle(isSelected ? palette.brandPrimary : palette.inkTertiary)
                                        }
                                    }.buttonStyle(.plain)

                                    if isSelected && event.isHost {
                                        Toggle(
                                            "Can invite others",
                                            isOn: Binding(
                                                get: { canInviteIds.contains(friend.id) },
                                                set: { enabled in
                                                    if enabled { canInviteIds.insert(friend.id) } else { canInviteIds.remove(friend.id) }
                                                }
                                            )
                                        )
                                        .font(.system(size: 13))
                                        .tint(palette.brandPrimary)
                                        .padding(.leading, 48)
                                    }
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(RoundedRectangle(cornerRadius: 14).fill(isSelected ? palette.brandTint : palette.subtle))
                                .overlay(RoundedRectangle(cornerRadius: 14).stroke(isSelected ? palette.brandPrimary : palette.hairline, lineWidth: 1))
                            }
                        }
                    }

                    Button {
                        sendInvites()
                    } label: {
                        Text(isSending ? "Sending..." : "Send Invitations (\(selectedIds.count))")
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(Color.white)
                            .frame(maxWidth: .infinity, minHeight: 46)
                            .background(Capsule().fill((selectedIds.isEmpty || isSending) ? palette.inkTertiary : palette.brandPrimary))
                    }
                    .buttonStyle(.plain)
                    .disabled(selectedIds.isEmpty || isSending)
                }
            }
            .padding(20)
            .background(palette.elevated)
            .navigationTitle("Invite to Event")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    private func sendInvites() {
        guard !selectedIds.isEmpty, !isSending else { return }
        isSending = true
        let specs: [(peerId: String, handle: String, canInvite: Bool)] = eligibleFriends
            .filter { selectedIds.contains($0.id) }
            .map { (peerId: $0.id, handle: $0.handle, canInvite: event.isHost && canInviteIds.contains($0.id)) }
        Task {
            let ok = await store.inviteToEvent(eventId: event.id, invitees: specs)
            isSending = false
            if ok { dismiss() }
        }
    }
}

private func renderQrMatrixCGImage(_ matrix: QrMatrixPayload, pixelSize: Int = 1024) -> CGImage? {
    let totalModules = matrix.size + matrix.quietZone * 2
    guard totalModules > 0 else { return nil }
    let modulePx = max(2, pixelSize / totalModules)
    let dim = totalModules * modulePx
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: dim,
        height: dim,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { return nil }
    ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
    ctx.fill(CGRect(x: 0, y: 0, width: dim, height: dim))
    ctx.setFillColor(red: 15.0 / 255.0, green: 20.0 / 255.0, blue: 25.0 / 255.0, alpha: 1)
    for row in 0..<matrix.size {
        for col in 0..<matrix.size where matrix.isDark(row: row, col: col) {
            let x = (col + matrix.quietZone) * modulePx
            let y = (totalModules - 1 - (row + matrix.quietZone)) * modulePx
            ctx.fill(CGRect(x: x, y: y, width: modulePx, height: modulePx))
        }
    }
    return ctx.makeImage()
}

private func exportQrMatrixPngUrl(_ matrix: QrMatrixPayload, eventId: String) -> URL? {
    guard let cgImage = renderQrMatrixCGImage(matrix, pixelSize: 1024) else { return nil }
    let pngData: Data?
    #if os(iOS)
    pngData = UIImage(cgImage: cgImage).pngData()
    #elseif os(macOS)
    let rep = NSBitmapImageRep(cgImage: cgImage)
    pngData = rep.representation(using: .png, properties: [:])
    #else
    pngData = nil
    #endif
    guard let pngData else { return nil }
    let slug = eventId.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }.prefix(24)
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("mycelium-checkin-\(slug.isEmpty ? "event" : String(slug)).png")
    do {
        try pngData.write(to: url, options: .atomic)
        return url
    } catch {
        return nil
    }
}

private struct EventCheckinQrSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let event: MyceliumEventItem

    @State private var payload: EventCheckinQrPayload?
    @State private var shareImageUrl: URL?
    @State private var isLoading = true

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    if isLoading {
                        ProgressView("Preparing check-in code...")
                            .padding(.top, 40)
                    } else if let payload, let matrix = payload.qrMatrix {
                        VStack(spacing: 14) {
                            Text(event.title)
                                .font(.system(size: 18, weight: .bold))
                                .foregroundStyle(Color(hex: 0x0F1419))
                                .multilineTextAlignment(.center)
                            MyceliumQrMatrixCanvasView(matrix: matrix, accessibilityLabelText: "Venue Check-In QR Code")
                                .frame(width: 240, height: 240)
                            Text("Display or print this code at the venue so guests can check in.")
                                .font(.system(size: 13))
                                .foregroundStyle(Color(hex: 0x536471))
                                .multilineTextAlignment(.center)
                        }
                        .padding(20)
                        .frame(maxWidth: .infinity)
                        .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(Color.white))
                        .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).stroke(palette.hairline, lineWidth: 1))

                        HStack(spacing: 10) {
                            if let shareImageUrl {
                                ShareLink(item: shareImageUrl) {
                                    Label("Share QR", systemImage: "square.and.arrow.up")
                                        .font(.system(size: 15, weight: .bold))
                                        .foregroundStyle(Color.white)
                                        .frame(maxWidth: .infinity, minHeight: 46)
                                        .background(Capsule().fill(palette.brandPrimary))
                                }.buttonStyle(.plain)
                            } else {
                                ShareLink(item: payload.uri) {
                                    Label("Share Code", systemImage: "square.and.arrow.up")
                                        .font(.system(size: 15, weight: .bold))
                                        .foregroundStyle(Color.white)
                                        .frame(maxWidth: .infinity, minHeight: 46)
                                        .background(Capsule().fill(palette.brandPrimary))
                                }.buttonStyle(.plain)
                            }

                            #if os(iOS)
                            Button {
                                printCheckinQr(matrix: matrix)
                            } label: {
                                Label("Print", systemImage: "printer.fill")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .frame(maxWidth: .infinity, minHeight: 46)
                                    .background(Capsule().fill(palette.brandTint))
                            }.buttonStyle(.plain)
                            #elseif os(macOS)
                            Button {
                                printCheckinQrMac(matrix: matrix)
                            } label: {
                                Label("Print", systemImage: "printer.fill")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .frame(maxWidth: .infinity, minHeight: 46)
                                    .background(Capsule().fill(palette.brandTint))
                            }.buttonStyle(.plain)
                            #endif
                        }
                    } else {
                        Text("Check-in code isn't available on this device.")
                            .font(.system(size: 14.5))
                            .foregroundStyle(palette.inkSecondary)
                            .multilineTextAlignment(.center)
                            .padding(.top, 32)
                    }
                }
                .padding(20)
            }
            .background(palette.elevated)
            .qrScannerFriendlyBrightness(active: !isLoading && payload?.qrMatrix != nil)
            .navigationTitle("Venue Check-In")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
            .task {
                isLoading = true
                let loaded = await store.fetchEventCheckinQr(eventId: event.id)
                payload = loaded
                if let matrix = loaded?.qrMatrix {
                    shareImageUrl = exportQrMatrixPngUrl(matrix, eventId: event.id)
                }
                isLoading = false
            }
        }
    }

    #if os(iOS)
    private func printCheckinQr(matrix: QrMatrixPayload) {
        guard let cgImage = renderQrMatrixCGImage(matrix, pixelSize: 1024) else { return }
        let printController = UIPrintInteractionController.shared
        let info = UIPrintInfo(dictionary: nil)
        info.outputType = .general
        info.jobName = "\(event.title) Check-In QR"
        printController.printInfo = info
        printController.printingItem = UIImage(cgImage: cgImage)
        printController.present(animated: true)
    }
    #elseif os(macOS)
    private func printCheckinQrMac(matrix: QrMatrixPayload) {
        guard let cgImage = renderQrMatrixCGImage(matrix, pixelSize: 1024) else { return }
        let image = NSImage(cgImage: cgImage, size: NSSize(width: 420, height: 420))
        let imageView = NSImageView(frame: NSRect(x: 0, y: 0, width: 420, height: 420))
        imageView.image = image
        imageView.imageScaling = .scaleProportionallyUpOrDown
        let op = NSPrintOperation(view: imageView)
        op.jobTitle = "\(event.title) Check-In QR"
        op.run()
    }
    #endif
}

private struct EventCheckinScanSheet: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    let event: MyceliumEventItem

    @State private var pastedCode = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var scanRearmToken: UInt64 = 0

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var canSubmit: Bool {
        !pastedCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isSubmitting
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Scan the venue check-in code for \"\(event.title)\".")
                        .font(.system(size: 14.5))
                        .foregroundStyle(palette.inkSecondary)

                    ZStack {
                        CameraQrScannerRepresentable(rearmToken: scanRearmToken) { scanned in
                            submitCheckin(scanned)
                        }
                        .frame(height: 260)
                        .clipShape(RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl))
                        RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl)
                            .stroke(Color.white, lineWidth: 2.5)
                            .frame(width: 200, height: 200)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Or paste a check-in link")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                        TextField("Paste check-in link...", text: $pastedCode)
                            .textFieldStyle(.plain)
                            .padding(12)
                            .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
                            .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).stroke(palette.hairline, lineWidth: 1))
                            .foregroundStyle(palette.inkPrimary)
                            .onChange(of: pastedCode) { _ in errorMessage = nil }

                        if let errorMessage {
                            Text(errorMessage)
                                .font(.system(size: 13))
                                .foregroundStyle(palette.likeRose)
                        }

                        Button {
                            submitCheckin(pastedCode)
                        } label: {
                            Text(isSubmitting ? "Checking in..." : "Check In")
                                .font(.system(size: 15, weight: .bold))
                                .foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 46)
                                .background(Capsule().fill(canSubmit ? palette.repostEmerald : palette.inkTertiary))
                        }
                        .buttonStyle(.plain)
                        .disabled(!canSubmit)
                    }
                }
                .padding(20)
            }
            .background(palette.elevated)
            .navigationTitle("Check In")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }

    private func submitCheckin(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isSubmitting else { return }
        isSubmitting = true
        errorMessage = nil
        Task {
            let ok = await store.scanEventCheckin(uri: trimmed)
            isSubmitting = false
            if ok {
                dismiss()
            } else {
                errorMessage = store.lastCheckinError ?? "Couldn't check in with that code."
                scanRearmToken &+= 1
            }
        }
    }
}

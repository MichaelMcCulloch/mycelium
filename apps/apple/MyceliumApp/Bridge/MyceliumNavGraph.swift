// SPDX-License-Identifier: AGPL-3.0-or-later
// MyceliumNavGraph — Canonical Immutable Navigation Routes & Loop-Collapsing Back Stack

import Foundation

public enum NavRoute: Equatable, Hashable, Sendable {
    case tab(MyceliumNavTab)
    case chatThread(conversationId: String)
    case postThread(postId: String)
    case userProfile(peerId: String)
    case search
    case eventFocus(eventId: String)

    public var associatedTab: MyceliumNavTab? {
        switch self {
        case .tab(let tab): return tab
        case .chatThread: return .messages
        case .postThread: return .home
        case .userProfile: return nil
        case .search: return nil
        case .eventFocus: return .events
        }
    }

    public var backLabel: String {
        switch self {
        case .tab(let tab): return tab.rawValue
        case .chatThread: return "Chat"
        case .postThread: return "Post"
        case .userProfile: return "Profile"
        case .search: return "Search"
        case .eventFocus: return "Events"
        }
    }
}

public struct NavBackStack: Equatable, Sendable {
    public private(set) var routes: [NavRoute]

    public init(root: MyceliumNavTab = .home) {
        self.routes = [.tab(root)]
    }

    public var current: NavRoute {
        routes.last ?? .tab(.home)
    }

    public var previous: NavRoute? {
        routes.count >= 2 ? routes[routes.count - 2] : nil
    }

    public var canPop: Bool {
        routes.count > 1
    }

    public var activeTab: MyceliumNavTab {
        for route in routes.reversed() {
            if case .tab(let tab) = route {
                return tab
            }
        }
        return .home
    }

    public var backButtonLabel: String {
        guard let prev = previous else { return "Back" }
        switch (prev, current) {
        case (.tab(.messages), .chatThread): return "Messages"
        default: return prev.backLabel
        }
    }

    public mutating func push(_ route: NavRoute) {
        guard current != route else { return }
        // Collapse navigation loops (e.g. EventFocus -> Event Chat -> EventFocus)
        if let existingIndex = routes.lastIndex(of: route) {
            routes = Array(routes.prefix(existingIndex + 1))
            return
        }
        routes.append(route)
    }

    @discardableResult
    public mutating func pop() -> NavRoute? {
        guard routes.count > 1 else { return nil }
        return routes.removeLast()
    }

    public mutating func selectTab(_ next: MyceliumNavTab) {
        let currentRootTab = activeTab
        let targetRoot: [NavRoute] = next == .home ? [.tab(.home)] : [.tab(.home), .tab(next)]

        // Re-tapping the active tab pops back to that tab's root.
        if next == currentRootTab {
            if case .tab(next) = current {
                routes = targetRoot
                return
            }
            if let tabIdx = routes.lastIndex(of: .tab(next)) {
                routes = Array(routes.prefix(tabIdx + 1))
            } else {
                routes = targetRoot
            }
            return
        }

        // Switching to a different tab resets stack cleanly to [Home] or [Home, next].
        routes = targetRoot
    }

    public mutating func openDeepLink(tab: MyceliumNavTab, route: NavRoute? = nil) {
        var next: [NavRoute] = tab == .home ? [.tab(.home)] : [.tab(.home), .tab(tab)]
        if let route, route != .tab(tab), route != .tab(.home) {
            next.append(route)
        }
        routes = next
    }

    public mutating func popMatching(_ predicate: (NavRoute) -> Bool) {
        var filtered: [NavRoute] = []
        for route in routes where !predicate(route) {
            if let last = filtered.last, last == route { continue }
            filtered.append(route)
        }
        routes = filtered.isEmpty ? [.tab(.home)] : filtered
    }

    public mutating func replaceAll(matching oldRoute: NavRoute, with newRoute: NavRoute) {
        guard oldRoute != newRoute else { return }
        var updated: [NavRoute] = []
        for route in routes {
            let candidate = (route == oldRoute) ? newRoute : route
            if let last = updated.last, last == candidate { continue }
            updated.append(candidate)
        }
        routes = updated.isEmpty ? [.tab(.home)] : updated
    }

    public mutating func popToRoot(of tab: MyceliumNavTab) {
        if let idx = routes.lastIndex(of: .tab(tab)) {
            routes = Array(routes.prefix(idx + 1))
        } else {
            routes = tab == .home ? [.tab(.home)] : [.tab(.home), .tab(tab)]
        }
    }

    public mutating func replaceTop(with route: NavRoute) {
        guard !routes.isEmpty else {
            routes = [route]
            return
        }
        routes[routes.count - 1] = route
    }
}

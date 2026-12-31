// SPDX-License-Identifier: AGPL-3.0-or-later
// Mycelium Clear — SwiftUI Design System Tokens & Shared UI Primitives

import AVKit
import CoreTransferable
import Foundation
import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
public typealias PlatformImage = UIImage
#elseif canImport(AppKit)
import AppKit
public typealias PlatformImage = NSImage
#endif

public enum MyceliumAppearanceMode: String, CaseIterable, Identifiable, Codable {
    case system = "system", light = "light", dark = "dark"
    public var id: String { rawValue }
    public var displayTitle: String { self == .system ? "System" : (self == .light ? "Light" : "Dark") }
    public var preferredColorScheme: ColorScheme? { self == .system ? nil : (self == .light ? .light : .dark) }
    public static func fromStored(_ raw: String?) -> MyceliumAppearanceMode {
        switch (raw ?? "").lowercased() {
        case "light": return .light
        case "dark", "dimnavy": return .dark
        default: return .system
        }
    }
}

public struct MyceliumPalette {
    public let isDark: Bool
    public init(colorScheme: ColorScheme) { self.isDark = (colorScheme == .dark) }

    public var canvas: Color { isDark ? Color(hex: 0x15202B) : Color(hex: 0xFFFFFF) }
    public var subtle: Color { isDark ? Color(hex: 0x1C2732) : Color(hex: 0xF7F9FB) }
    public var elevated: Color { isDark ? Color(hex: 0x1E2732) : Color(hex: 0xFFFFFF) }
    public var hairline: Color { isDark ? Color(hex: 0x2F3B47) : Color(hex: 0xEFF3F4) }
    public var inkPrimary: Color { isDark ? Color(hex: 0xF7F9F9) : Color(hex: 0x0F1419) }
    public var inkSecondary: Color { isDark ? Color(hex: 0x8B98A5) : Color(hex: 0x536471) }
    public var inkTertiary: Color { isDark ? Color(hex: 0x6B7B8A) : Color(hex: 0x8B98A5) }
    public var brandPrimary: Color { isDark ? Color(hex: 0x1D9BF0) : Color(hex: 0x1185FE) }
    public var brandTint: Color { isDark ? Color(hex: 0x152D44) : Color(hex: 0xE8F3FF) }
    public var likeRose: Color { Color(hex: 0xF43F5E) }
    public var repostEmerald: Color { Color(hex: 0x10B981) }
    public var onlineGreen: Color { Color(hex: 0x10B981) }
    public var addressUnlockedBg: Color { isDark ? Color(hex: 0x103326) : Color(hex: 0xE7F7EF) }
    public var addressUnlockedInk: Color { isDark ? Color(hex: 0x4ADE80) : Color(hex: 0x0F7A4A) }

    public static func eventBannerGradient(index: Int) -> LinearGradient {
        let pairs: [(UInt32, UInt32)] = [(0x4F46E5, 0x1185FE), (0xFB7185, 0xEA580C), (0x10B981, 0x0D9488), (0xF59E0B, 0xD97706)]
        let (c1, c2) = pairs[abs(index) % pairs.count]
        return LinearGradient(colors: [Color(hex: c1), Color(hex: c2)], startPoint: .topLeading, endPoint: .bottomTrailing)
    }

    private static let avatarColors: [Color] = [
        Color(hex: 0x1185FE), Color(hex: 0x0EA5E9), Color(hex: 0x10B981),
        Color(hex: 0xF59E0B), Color(hex: 0xEC4899), Color(hex: 0x8B5CF6)
    ]

    public static func avatarFill(for seed: String) -> Color {
        let key = seed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if key.isEmpty || key == "local" || key == "@you" || key == "you" || key == "@local-node" || key == "local-node" {
            return Color(hex: 0x1185FE)
        }
        var hash: UInt64 = 5381
        for byte in key.utf8 { hash = ((hash << 5) &+ hash) &+ UInt64(byte) }
        return avatarColors[Int(hash % UInt64(avatarColors.count))]
    }

    public static func avatarColor(hexString: String?, fallbackSeed: String) -> Color {
        if let raw = hexString?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            let clean = raw.hasPrefix("#") ? String(raw.dropFirst()) : raw
            if clean.count == 6, let value = UInt32(clean, radix: 16) {
                return Color(hex: value)
            }
        }
        return avatarFill(for: fallbackSeed)
    }
}

public enum MyceliumVisibilityRingSpec: String, CaseIterable, Identifiable, Sendable {
    case friends = "RING_FRIENDS", publicRing = "RING_PUBLIC"
    public var id: String { rawValue }
    public var code: String { rawValue }
    public var label: String { self == .publicRing ? "Public" : "Friends" }
    public var isPublic: Bool { self == .publicRing }
    public static let defaultRing: MyceliumVisibilityRingSpec = .friends
    public static func fromCode(_ raw: String?) -> MyceliumVisibilityRingSpec {
        let t = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return allCases.first(where: { $0.code == t }) ?? defaultRing
    }
    public static func isPublicRing(_ raw: String?) -> Bool { fromCode(raw).isPublic }
}

public struct VisibilityRingBadgeView: View {
    let ring: String, palette: MyceliumPalette
    var publicFontSize: CGFloat = 12
    public var body: some View {
        if MyceliumVisibilityRingSpec.isPublicRing(ring) {
            Image(systemName: "globe").font(.system(size: publicFontSize)).foregroundStyle(palette.inkSecondary)
        }
    }
}

public struct MyceliumHandleText: View {
    @Environment(\.colorScheme) private var colorScheme
    public let handle: String
    public var shortTag: String? = nil
    public var suffix: String = ""
    public var handleColor: Color? = nil
    public var tagColor: Color? = nil

    public init(
        handle: String,
        shortTag: String? = nil,
        suffix: String = "",
        handleColor: Color? = nil,
        tagColor: Color? = nil
    ) {
        self.handle = handle
        self.shortTag = shortTag
        self.suffix = suffix
        self.handleColor = handleColor
        self.tagColor = tagColor
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    private var normalizedHandle: String {
        let trimmed = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        return trimmed.hasPrefix("@") ? trimmed : "@\(trimmed)"
    }

    private var normalizedTag: String {
        let trimmed = (shortTag ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.hasPrefix("#") ? String(trimmed.dropFirst()) : trimmed
    }

    public var body: some View {
        let primaryColor = handleColor ?? palette.inkSecondary
        let secondaryTagColor = tagColor ?? palette.inkTertiary.opacity(0.65)
        let base = Text(normalizedHandle).foregroundColor(primaryColor)
        let tag = (!normalizedTag.isEmpty && !normalizedHandle.contains("#"))
            ? Text("#\(normalizedTag)").monospacedDigit().foregroundColor(secondaryTagColor)
            : Text("")
        let tail = suffix.isEmpty ? Text("") : Text(suffix).foregroundColor(primaryColor)
        (base + tag + tail).lineLimit(1)
    }
}

public enum MyceliumTokens {
    public static let radiusSm: CGFloat = 8, radiusMd: CGFloat = 12, radiusLg: CGFloat = 16, radiusXl: CGFloat = 20
    #if os(macOS)
    public static let minHitTarget: CGFloat = 36
    #else
    public static let minHitTarget: CGFloat = 44
    #endif
    public static func bouncySpring(reduceMotion: Bool) -> Animation {
        reduceMotion ? .easeOut(duration: 0.15) : .interpolatingSpring(stiffness: 360, damping: 22)
    }
}

extension Color {
    public init(hex: UInt32, opacity: Double = 1.0) {
        self.init(.sRGB, red: Double((hex >> 16) & 0xFF) / 255.0, green: Double((hex >> 8) & 0xFF) / 255.0, blue: Double(hex & 0xFF) / 255.0, opacity: opacity)
    }
}

/// Circular avatar with an unclipped bottom-trailing online indicator dot.
public struct MyceliumAvatarView: View {
    let name: String
    var dataUrl: String? = nil, colorHex: String? = nil, rootId: String? = nil, size: CGFloat = 40, showOnlineDot: Bool = false
    let palette: MyceliumPalette

    private var initials: String {
        let cleaned = name.trimmingCharacters(in: CharacterSet(charactersIn: "@ "))
        let parts = cleaned.split(separator: " ")
        return parts.count >= 2 ? "\(parts[0].prefix(1))\(parts[1].prefix(1))".uppercased() : String(cleaned.prefix(2)).uppercased()
    }

    private var resolvedFillColor: Color {
        let trimmedRoot = rootId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let seed = trimmedRoot.isEmpty ? name : trimmedRoot
        return MyceliumPalette.avatarColor(hexString: colorHex, fallbackSeed: seed)
    }

    public var body: some View {
        ZStack(alignment: .bottomTrailing) {
            MyceliumCachedImage(dataUrl: dataUrl) { img in
                img.resizable().scaledToFill().frame(width: size, height: size).clipShape(Circle())
            } placeholder: {
                Circle().fill(resolvedFillColor).frame(width: size, height: size)
                    .overlay(Text(initials.isEmpty ? "M" : initials).font(.system(size: max(12, size * 0.36), weight: .bold)).foregroundStyle(Color.white))
            }
            if showOnlineDot {
                let dotSize = min(18, max(11, size * 0.26))
                Circle().fill(palette.onlineGreen).frame(width: dotSize, height: dotSize)
                    .overlay(Circle().stroke(palette.canvas, lineWidth: size >= 60 ? 2.5 : 2.0))
            }
        }
        .frame(width: size, height: size)
        .accessibilityLabel(name)
    }
}

/// Thread-safe 32 MiB bounded image cache (`NSCache`) decoding off the main actor.
public final class MyceliumImageCache: @unchecked Sendable {
    public static let shared = MyceliumImageCache()
    private let cache: NSCache<NSString, PlatformImage> = {
        let c = NSCache<NSString, PlatformImage>()
        c.countLimit = 256
        c.totalCostLimit = 32 * 1024 * 1024
        return c
    }()
    private init() {}

    public static func cacheKey(for dataUrl: String) -> String { "\(dataUrl.count):\(dataUrl.prefix(32)):\(dataUrl.suffix(32))" }
    public static func dataCacheKey(for data: Data) -> String {
        let p = data.prefix(16).map { String(format: "%02x", $0) }.joined()
        let s = data.suffix(16).map { String(format: "%02x", $0) }.joined()
        return "data:\(data.count):\(p):\(s)"
    }

    public func cachedImage(for dataUrl: String?) -> Image? {
        guard let raw = dataUrl, !raw.isEmpty else { return nil }
        return cache.object(forKey: Self.cacheKey(for: raw) as NSString).map(Self.swiftUIImage(from:))
    }

    public func cachedImage(forData data: Data?) -> Image? {
        guard let data, !data.isEmpty else { return nil }
        return cache.object(forKey: Self.dataCacheKey(for: data) as NSString).map(Self.swiftUIImage(from:))
    }

    public func decodeAndCache(dataUrl: String) async -> Image? {
        guard !dataUrl.isEmpty else { return nil }
        let key = Self.cacheKey(for: dataUrl)
        if let hit = cache.object(forKey: key as NSString) { return Self.swiftUIImage(from: hit) }
        let decoded: PlatformImage? = await Task.detached(priority: .userInitiated) {
            if let hit = self.cache.object(forKey: key as NSString) { return hit }
            let b64 = dataUrl.range(of: ";base64,").map { String(dataUrl[$0.upperBound...]) } ?? dataUrl
            guard let data = Data(base64Encoded: b64), let img = Self.platformImage(from: data) else { return nil }
            self.cache.setObject(img, forKey: key as NSString, cost: max(1, Self.estimatedByteCost(of: img, compressedSize: data.count)))
            return img
        }.value
        return decoded.map(Self.swiftUIImage(from:))
    }

    public func decodeAndCache(data: Data) async -> Image? {
        guard !data.isEmpty else { return nil }
        let key = Self.dataCacheKey(for: data)
        if let hit = cache.object(forKey: key as NSString) { return Self.swiftUIImage(from: hit) }
        let decoded: PlatformImage? = await Task.detached(priority: .userInitiated) {
            if let hit = self.cache.object(forKey: key as NSString) { return hit }
            guard let img = Self.platformImage(from: data) else { return nil }
            self.cache.setObject(img, forKey: key as NSString, cost: max(1, Self.estimatedByteCost(of: img, compressedSize: data.count)))
            return img
        }.value
        return decoded.map(Self.swiftUIImage(from:))
    }

    private nonisolated static func platformImage(from data: Data) -> PlatformImage? {
        #if canImport(UIKit)
        return UIImage(data: data)
        #elseif canImport(AppKit)
        return NSImage(data: data)
        #else
        return nil
        #endif
    }

    private nonisolated static func swiftUIImage(from img: PlatformImage) -> Image {
        #if canImport(UIKit)
        return Image(uiImage: img)
        #elseif canImport(AppKit)
        return Image(nsImage: img)
        #endif
    }

    private nonisolated static func estimatedByteCost(of img: PlatformImage, compressedSize: Int) -> Int {
        #if canImport(UIKit)
        if let cg = img.cgImage { return max(1, cg.bytesPerRow * cg.height) }
        return max(compressedSize, Int(img.size.width * img.size.height * 4))
        #elseif canImport(AppKit)
        if let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) { return max(1, cg.bytesPerRow * cg.height) }
        return max(compressedSize, Int(img.size.width * img.size.height * 4))
        #endif
    }
}

public struct MyceliumCachedImage<Content: View, Placeholder: View>: View {
    private let dataUrl: String?, rawData: Data?
    private let content: (Image) -> Content, placeholder: () -> Placeholder
    @State private var decodedImage: Image?
    @State private var decodedKey = ""

    public init(dataUrl: String?, @ViewBuilder content: @escaping (Image) -> Content, @ViewBuilder placeholder: @escaping () -> Placeholder = { EmptyView() }) {
        self.dataUrl = dataUrl; self.rawData = nil; self.content = content; self.placeholder = placeholder
    }
    public init(data: Data?, @ViewBuilder content: @escaping (Image) -> Content, @ViewBuilder placeholder: @escaping () -> Placeholder = { EmptyView() }) {
        self.dataUrl = nil; self.rawData = data; self.content = content; self.placeholder = placeholder
    }

    private var cacheKey: String {
        if let raw = dataUrl, !raw.isEmpty { return MyceliumImageCache.cacheKey(for: raw) }
        if let data = rawData, !data.isEmpty { return MyceliumImageCache.dataCacheKey(for: data) }
        return ""
    }

    private var immediateImage: Image? {
        if let raw = dataUrl, !raw.isEmpty { return MyceliumImageCache.shared.cachedImage(for: raw) ?? (decodedKey == cacheKey ? decodedImage : nil) }
        if let data = rawData, !data.isEmpty { return MyceliumImageCache.shared.cachedImage(forData: data) ?? (decodedKey == cacheKey ? decodedImage : nil) }
        return nil
    }

    public var body: some View {
        let key = cacheKey
        Group { if let img = immediateImage { content(img) } else { placeholder() } }
            .task(id: key) {
                guard !key.isEmpty else { decodedImage = nil; decodedKey = ""; return }
                if immediateImage != nil { return }
                let loaded: Image? = if let raw = dataUrl, !raw.isEmpty { await MyceliumImageCache.shared.decodeAndCache(dataUrl: raw) }
                else if let data = rawData, !data.isEmpty { await MyceliumImageCache.shared.decodeAndCache(data: data) }
                else { nil }
                if !Task.isCancelled { decodedKey = key; decodedImage = loaded }
            }
    }
}

public struct MyceliumBrandMarkView: View {
    var size: CGFloat = 28
    public var body: some View {
        Image("MyceliumBrandEmblem").resizable().interpolation(.high).antialiased(true).scaledToFit()
            .frame(width: size, height: size).accessibilityHidden(true)
    }
}

/// Shared sticky top app bar across all 5 root tabs.
public struct MyceliumTopAppBar: View {
    var title: String = "Mycelium"
    let palette: MyceliumPalette, isSearchActive: Bool
    let onToggleSearch: () -> Void, onOpenAddFriend: () -> Void, onOpenSettings: () -> Void
    var onOpenComposePost: (() -> Void)? = nil

    public var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                MyceliumBrandMarkView(size: 26)
                Text(title).font(.system(size: 20, weight: .bold)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                Spacer()
                barIcon(isSearchActive ? "xmark" : "magnifyingglass", tint: palette.inkPrimary, label: "Search", action: onToggleSearch)
                barIcon("qrcode", tint: palette.inkPrimary, label: "Add a Friend", action: onOpenAddFriend)
                barIcon("gearshape", tint: palette.inkPrimary, label: "Settings", action: onOpenSettings)
                if let onOpenComposePost { barIcon("square.and.pencil", tint: palette.brandPrimary, label: "New Post", action: onOpenComposePost) }
            }
            .padding(.horizontal, 16).padding(.vertical, 6).background(palette.canvas)
            Rectangle().fill(palette.hairline).frame(height: 1)
        }
    }

    private func barIcon(_ sys: String, tint: Color, label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: sys).font(.system(size: 17, weight: .semibold)).foregroundStyle(tint)
                .frame(width: MyceliumTokens.minHitTarget, height: MyceliumTokens.minHitTarget)
        }.buttonStyle(.plain).accessibilityLabel(label)
    }
}

public struct SearchEmptyPromptView: View {
    public let palette: MyceliumPalette

    public init(palette: MyceliumPalette) {
        self.palette = palette
    }

    public var body: some View {
        VStack(spacing: 12) {
            Spacer(minLength: 48)
            Circle()
                .fill(palette.brandTint)
                .frame(width: 56, height: 56)
                .overlay(
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(palette.brandPrimary)
                )
            Text("Search friends, messages, events, or posts")
                .font(.system(size: 15.5, weight: .semibold))
                .foregroundStyle(palette.inkSecondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(palette.canvas)
    }
}

/// Shared rounded media thumbnail with lightbox trigger.
public struct MyceliumMediaThumb: View {
    let dataUrl: String, maxHeight: CGFloat, cornerRadius: CGFloat, palette: MyceliumPalette
    var bordered: Bool = true
    let onTap: () -> Void

    public var body: some View {
        Button(action: onTap) {
            MyceliumCachedImage(dataUrl: dataUrl) { img in
                img.resizable().scaledToFill().frame(maxWidth: .infinity, maxHeight: maxHeight).clipped()
                    .clipShape(RoundedRectangle(cornerRadius: cornerRadius))
                    .overlay(RoundedRectangle(cornerRadius: cornerRadius).stroke(bordered ? palette.hairline : Color.clear, lineWidth: 1))
            } placeholder: {
                RoundedRectangle(cornerRadius: cornerRadius).fill(palette.subtle).frame(maxWidth: .infinity, height: min(200, maxHeight))
            }
        }.buttonStyle(.plain)
    }
}

/// Spring reaction button with `.monospacedDigit()` count so toggling never shifts sibling icons.
public struct JuicyReactionButton: View {
    let systemImage: String, count: Int, tint: Color, accessibilityLabelText: String
    var iconSize: CGFloat = 17, showCount: Bool = true, reduceMotion: Bool = false
    let action: () -> Void
    @State private var pulsing = false

    public var body: some View {
        Button {
            #if canImport(UIKit) && !os(macOS)
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            #endif
            if !reduceMotion {
                withAnimation(.spring(response: 0.08, dampingFraction: 0.5)) { pulsing = true }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.075) {
                    withAnimation(.spring(response: 0.16, dampingFraction: 0.6)) { pulsing = false }
                }
            }
            action()
        } label: {
            HStack(spacing: 4) {
                Image(systemName: systemImage).font(.system(size: iconSize)).scaleEffect(pulsing && !reduceMotion ? 1.28 : 1.0)
                if showCount && count > 0 {
                    Text("\(count)").font(.system(size: 13, weight: .medium)).monospacedDigit().lineLimit(1)
                }
            }
            .foregroundStyle(tint)
            .frame(minWidth: MyceliumTokens.minHitTarget, minHeight: MyceliumTokens.minHitTarget, alignment: showCount ? .leading : .center)
            .contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityLabel(accessibilityLabelText)
    }
}

public struct PostPhotoLightboxView: View {
    let mediaDataUrl: String, onDismiss: () -> Void
    @State private var scale: CGFloat = 1.0, lastScale: CGFloat = 1.0, offset: CGSize = .zero, lastOffset: CGSize = .zero

    public var body: some View {
        ZStack(alignment: .topTrailing) {
            Color.black.ignoresSafeArea().onTapGesture { if scale <= 1.02 { onDismiss() } }
            MyceliumCachedImage(dataUrl: mediaDataUrl) { image in
                image.resizable().scaledToFit().scaleEffect(scale).offset(offset).frame(maxWidth: .infinity, maxHeight: .infinity)
                    .onTapGesture(count: 2) {
                        withAnimation(.spring(response: 0.25, dampingFraction: 0.8)) {
                            scale = scale > 1.2 ? 1.0 : 2.5; lastScale = scale; offset = .zero; lastOffset = .zero
                        }
                    }
                    .gesture(MagnificationGesture().onChanged { scale = min(max(lastScale * $0, 1.0), 5.0) }.onEnded { _ in
                        lastScale = scale
                        if scale <= 1.02 { withAnimation(.spring(response: 0.25, dampingFraction: 0.8)) { scale = 1.0; lastScale = 1.0; offset = .zero; lastOffset = .zero } }
                    })
                    .simultaneousGesture(DragGesture().onChanged { v in
                        guard scale > 1.02 else { return }
                        offset = CGSize(width: lastOffset.width + v.translation.width, height: lastOffset.height + v.translation.height)
                    }.onEnded { _ in lastOffset = offset })
            } placeholder: { ProgressView().tint(Color.white) }
            Button(action: onDismiss) {
                Image(systemName: "xmark").font(.system(size: 16, weight: .bold)).foregroundStyle(Color.white)
                    .frame(width: 40, height: 40).background(Circle().fill(Color.black.opacity(0.6)))
            }.buttonStyle(.plain).padding(18).accessibilityLabel("Close photo")
        }
    }
}

// MARK: - Rich Media & Attachment Helpers

private enum MyceliumMediaTransferError: Error {
    case tooLarge
}

private struct MyceliumPickedMovieTransferable: Transferable {
    let data: Data
    let filename: String
    let mime: String

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .movie) { received in
            let url = received.file
            if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
               let fileSize = values.fileSize,
               fileSize > MyceliumMediaHelpers.maxRawMediaBytes {
                throw MyceliumMediaTransferError.tooLarge
            }
            let data = try Data(contentsOf: url)
            if data.count > MyceliumMediaHelpers.maxRawMediaBytes {
                throw MyceliumMediaTransferError.tooLarge
            }
            let ext = url.pathExtension.isEmpty ? "mp4" : url.pathExtension
            let name = url.lastPathComponent.isEmpty ? "video.\(ext)" : url.lastPathComponent
            let mime = UTType(filenameExtension: ext)?.preferredMIMEType ?? "video/mp4"
            return Self(data: data, filename: name, mime: mime)
        }
    }
}

public enum MyceliumMediaHelpers {
    /// Client-side raw upload read cap (`64 MB`); Rust enforces the post-compression `12 MiB` wire ceiling.
    public static let maxRawMediaBytes: Int = 64 * 1024 * 1024

    public enum AttachmentLoadOutcome: Equatable, Sendable {
        case loaded(MyceliumPendingAttachment)
        case tooLarge
        case failed
    }
    public static func isVideo(kind: String?, mime: String?, dataUrl: String? = nil) -> Bool {
        if kind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "video" { return true }
        if mime?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("video/") == true { return true }
        if dataUrl?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("data:video/") == true { return true }
        return false
    }

    public static func isImage(kind: String?, mime: String?, dataUrl: String? = nil) -> Bool {
        if kind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "image" { return true }
        if mime?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("image/") == true { return true }
        if dataUrl?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("data:image/") == true { return true }
        return false
    }

    public static func isFile(kind: String?, mime: String?, dataUrl: String? = nil) -> Bool {
        if isVideo(kind: kind, mime: mime, dataUrl: dataUrl) { return false }
        if isImage(kind: kind, mime: mime, dataUrl: dataUrl) { return false }
        if kind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "file" { return true }
        if let m = mime?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !m.isEmpty { return true }
        if let d = dataUrl?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), d.hasPrefix("data:") { return true }
        return false
    }

    public static func formattedSize(_ bytes: Int?) -> String? {
        guard let bytes, bytes > 0 else { return nil }
        return ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
    }

    public static func fileIconName(mime: String?, filename: String?) -> String {
        let lowerMime = (mime ?? "").lowercased()
        let ext = ((filename ?? "") as NSString).pathExtension.lowercased()
        if lowerMime.contains("pdf") || ext == "pdf" { return "doc.richtext" }
        if lowerMime.contains("zip") || lowerMime.contains("archive") || lowerMime.contains("compressed")
            || ["zip", "tar", "gz", "7z", "rar", "xz"].contains(ext) {
            return "doc.zipper"
        }
        if lowerMime.hasPrefix("text/") || ["txt", "md", "csv", "json", "log"].contains(ext) {
            return "doc.text"
        }
        if lowerMime.hasPrefix("audio/") || ["mp3", "wav", "m4a", "aac", "ogg", "flac"].contains(ext) {
            return "music.note"
        }
        return "doc.fill"
    }

    public static func loadPickedAttachment(from item: PhotosPickerItem) async -> MyceliumPendingAttachment? {
        if case .loaded(let attachment) = await loadPickedAttachmentOutcome(from: item) {
            return attachment
        }
        return nil
    }

    public static func loadPickedAttachmentOutcome(from item: PhotosPickerItem) async -> AttachmentLoadOutcome {
        let utTypes = item.supportedContentTypes
        let looksLikeVideo = utTypes.contains(where: { $0.conforms(to: .movie) || $0.conforms(to: .video) })
        if looksLikeVideo {
            do {
                let movie = try await item.loadTransferable(type: MyceliumPickedMovieTransferable.self)
                if let movie, !movie.data.isEmpty {
                    guard movie.data.count <= maxRawMediaBytes else { return .tooLarge }
                    let preferredType = utTypes.first(where: { $0.conforms(to: .movie) || $0.conforms(to: .video) })
                    let resolvedMime = preferredType?.preferredMIMEType ?? movie.mime
                    return .loaded(MyceliumPendingAttachment(data: movie.data, filename: movie.filename, mime: resolvedMime, kind: "video"))
                }
            } catch MyceliumMediaTransferError.tooLarge {
                return .tooLarge
            } catch {
                // Fall back to Data transfer below when FileRepresentation is unavailable.
            }
            if let data = try? await item.loadTransferable(type: Data.self), !data.isEmpty {
                guard data.count <= maxRawMediaBytes else { return .tooLarge }
                let preferredType = utTypes.first(where: { $0.conforms(to: .movie) || $0.conforms(to: .video) })
                let ext = preferredType?.preferredFilenameExtension ?? "mp4"
                let mime = preferredType?.preferredMIMEType ?? "video/mp4"
                return .loaded(MyceliumPendingAttachment(data: data, filename: "video.\(ext)", mime: mime, kind: "video"))
            }
            return .failed
        }

        if let data = try? await item.loadTransferable(type: Data.self), !data.isEmpty {
            guard data.count <= maxRawMediaBytes else { return .tooLarge }
            let preferredType = utTypes.first(where: { $0.conforms(to: .image) }) ?? utTypes.first
            let ext = preferredType?.preferredFilenameExtension ?? "jpg"
            let mime = preferredType?.preferredMIMEType ?? "image/jpeg"
            return .loaded(MyceliumPendingAttachment(data: data, filename: "photo.\(ext)", mime: mime, kind: "image"))
        }
        return .failed
    }

    public static func loadImportedFile(from url: URL) async -> MyceliumPendingAttachment? {
        if case .loaded(let attachment) = await loadImportedFileOutcome(from: url) {
            return attachment
        }
        return nil
    }

    public static func loadImportedFileOutcome(from url: URL) async -> AttachmentLoadOutcome {
        await Task.detached(priority: .userInitiated) {
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
               let fileSize = values.fileSize,
               fileSize > maxRawMediaBytes {
                return .tooLarge
            }
            if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
               let fileSize = attrs[.size] as? NSNumber,
               fileSize.intValue > maxRawMediaBytes {
                return .tooLarge
            }
            guard let data = try? Data(contentsOf: url), !data.isEmpty else { return .failed }
            guard data.count <= maxRawMediaBytes else { return .tooLarge }
            let rawName = url.lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
            let filename = rawName.isEmpty ? "attachment" : rawName
            let ext = url.pathExtension
            let utType = ext.isEmpty ? nil : UTType(filenameExtension: ext)
            let mime = utType?.preferredMIMEType ?? "application/octet-stream"
            let kind: String
            if let utType {
                if utType.conforms(to: .movie) || utType.conforms(to: .video) { kind = "video" }
                else if utType.conforms(to: .image) { kind = "image" }
                else { kind = "file" }
            } else if mime.lowercased().hasPrefix("video/") {
                kind = "video"
            } else if mime.lowercased().hasPrefix("image/") {
                kind = "image"
            } else {
                kind = "file"
            }
            return .loaded(MyceliumPendingAttachment(data: data, filename: filename, mime: mime, kind: kind))
        }.value
    }
}

public final class MyceliumMediaFileCache: @unchecked Sendable {
    public static let shared = MyceliumMediaFileCache()
    private let lock = NSLock()
    private var memoryUrls: [String: URL] = [:]

    private init() {}

    public func fileURL(forDataUrl dataUrl: String?, mime: String? = nil, filename: String? = nil) async -> URL? {
        guard let raw = dataUrl?.trimmingCharacters(in: .whitespacesAndNewlines),
              raw.lowercased().hasPrefix("data:"),
              let commaRange = raw.range(of: ";base64,") else {
            return nil
        }
        let headerMime = String(raw[raw.index(raw.startIndex, offsetBy: 5)..<commaRange.lowerBound])
            .split(separator: ";").first.map(String.init)
        let resolvedMime = (mime?.isEmpty == false ? mime : nil) ?? headerMime ?? "application/octet-stream"
        let safeName = Self.sanitizedFilename(filename, mime: resolvedMime)
        let key = "url:\(MyceliumImageCache.cacheKey(for: raw)):\(safeName)"
        if let existing = existingURL(forKey: key) { return existing }

        let b64 = String(raw[commaRange.upperBound...])
        return await Task.detached(priority: .userInitiated) {
            if let existing = self.existingURL(forKey: key) { return existing }
            guard let data = Data(base64Encoded: b64, options: .ignoreUnknownCharacters), !data.isEmpty else { return nil }
            return self.writeTempFile(data: data, key: key, filename: safeName)
        }.value
    }

    public func fileURL(forData data: Data, mime: String? = nil, filename: String? = nil) async -> URL? {
        guard !data.isEmpty else { return nil }
        let safeName = Self.sanitizedFilename(filename, mime: mime ?? "application/octet-stream")
        let key = "raw:\(MyceliumImageCache.dataCacheKey(for: data)):\(safeName)"
        if let existing = existingURL(forKey: key) { return existing }
        return await Task.detached(priority: .userInitiated) {
            if let existing = self.existingURL(forKey: key) { return existing }
            return self.writeTempFile(data: data, key: key, filename: safeName)
        }.value
    }

    private func existingURL(forKey key: String) -> URL? {
        lock.lock()
        let cached = memoryUrls[key]
        lock.unlock()
        if let cached, FileManager.default.fileExists(atPath: cached.path) {
            return cached
        }
        return nil
    }

    private func writeTempFile(data: Data, key: String, filename: String) -> URL? {
        var h1: UInt64 = 5381
        var h2: UInt64 = 14695981039346656037
        for b in key.utf8 {
            h1 = ((h1 << 5) &+ h1) &+ UInt64(b)
            h2 = (h2 ^ UInt64(b)) &* 1099511628211
        }
        let dirName = String(format: "%016llx%016llx", h1, h2)
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("MyceliumMediaCache", isDirectory: true)
            .appendingPathComponent(dirName, isDirectory: true)
        let target = dir.appendingPathComponent(filename)
        if FileManager.default.fileExists(atPath: target.path) {
            lock.lock(); memoryUrls[key] = target; lock.unlock()
            return target
        }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try data.write(to: target, options: .atomic)
            lock.lock(); memoryUrls[key] = target; lock.unlock()
            return target
        } catch {
            return nil
        }
    }

    private static func sanitizedFilename(_ raw: String?, mime: String) -> String {
        let base = ((raw ?? "") as NSString).lastPathComponent
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: ":", with: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let cleaned = (base.isEmpty || base == "." || base == "..") ? "attachment" : base
        let currentExt = (cleaned as NSString).pathExtension
        if !currentExt.isEmpty { return cleaned }
        let lowerMime = mime.lowercased()
        let inferredExt = UTType(mimeType: lowerMime)?.preferredFilenameExtension
            ?? (lowerMime.hasPrefix("video/") ? "mp4" : (lowerMime.hasPrefix("image/") ? "jpg" : "bin"))
        return "\(cleaned).\(inferredExt)"
    }
}

public struct MyceliumVideoPlayerView: View {
    private let dataUrl: String?, rawData: Data?, mime: String?, filename: String?
    private let maxHeight: CGFloat, cornerRadius: CGFloat, palette: MyceliumPalette
    private let isFromMe: Bool

    @State private var player: AVPlayer?
    @State private var isLoading = true

    public init(
        dataUrl: String?,
        mime: String? = nil,
        filename: String? = nil,
        maxHeight: CGFloat = 240,
        cornerRadius: CGFloat = 12,
        palette: MyceliumPalette,
        isFromMe: Bool = false
    ) {
        self.dataUrl = dataUrl; self.rawData = nil; self.mime = mime; self.filename = filename
        self.maxHeight = maxHeight; self.cornerRadius = cornerRadius; self.palette = palette; self.isFromMe = isFromMe
    }

    public init(
        data: Data?,
        mime: String? = nil,
        filename: String? = nil,
        maxHeight: CGFloat = 240,
        cornerRadius: CGFloat = 12,
        palette: MyceliumPalette,
        isFromMe: Bool = false
    ) {
        self.dataUrl = nil; self.rawData = data; self.mime = mime; self.filename = filename
        self.maxHeight = maxHeight; self.cornerRadius = cornerRadius; self.palette = palette; self.isFromMe = isFromMe
    }

    private var cacheKey: String {
        if let raw = dataUrl, !raw.isEmpty { return "v:\(MyceliumImageCache.cacheKey(for: raw)):\(filename ?? "")" }
        if let data = rawData, !data.isEmpty { return "vd:\(MyceliumImageCache.dataCacheKey(for: data)):\(filename ?? "")" }
        return ""
    }

    public var body: some View {
        Group {
            if let player {
                VideoPlayer(player: player)
                    .frame(maxWidth: .infinity)
                    .frame(height: min(maxHeight, 360))
                    .clipShape(RoundedRectangle(cornerRadius: cornerRadius))
                    .overlay(RoundedRectangle(cornerRadius: cornerRadius).stroke(isFromMe ? Color.white.opacity(0.24) : palette.hairline, lineWidth: 1))
            } else if isLoading {
                RoundedRectangle(cornerRadius: cornerRadius)
                    .fill(isFromMe ? Color.white.opacity(0.16) : palette.subtle)
                    .frame(maxWidth: .infinity)
                    .frame(height: min(160, maxHeight))
                    .overlay(ProgressView().tint(isFromMe ? Color.white : palette.brandPrimary))
            } else {
                HStack(spacing: 10) {
                    Image(systemName: "video.fill").font(.system(size: 18)).foregroundStyle(isFromMe ? Color.white : palette.brandPrimary)
                    Text((filename?.isEmpty == false) ? filename! : "Video attachment")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(isFromMe ? Color.white : palette.inkPrimary)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12).padding(.vertical, 10)
                .background(RoundedRectangle(cornerRadius: cornerRadius).fill(isFromMe ? Color.white.opacity(0.16) : palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: cornerRadius).stroke(isFromMe ? Color.white.opacity(0.24) : palette.hairline, lineWidth: 1))
            }
        }
        .task(id: cacheKey) {
            isLoading = true
            let resolved: URL?
            if let dataUrl, !dataUrl.isEmpty {
                resolved = await MyceliumMediaFileCache.shared.fileURL(forDataUrl: dataUrl, mime: mime, filename: filename)
            } else if let rawData, !rawData.isEmpty {
                resolved = await MyceliumMediaFileCache.shared.fileURL(forData: rawData, mime: mime, filename: filename)
            } else {
                resolved = nil
            }
            if !Task.isCancelled {
                player = resolved.map { AVPlayer(url: $0) }
                isLoading = false
            }
        }
        .onDisappear {
            player?.pause()
        }
    }
}

public struct MyceliumFileAttachmentCard: View {
    let dataUrl: String?, mime: String?, filename: String?, sizeBytes: Int?
    let palette: MyceliumPalette
    var isFromMe: Bool = false

    @State private var fileURL: URL?

    private var displayName: String {
        let trimmed = (filename ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "Attachment" : trimmed
    }

    private var sizeLabel: String? { MyceliumMediaHelpers.formattedSize(sizeBytes) }

    private var cacheKey: String {
        guard let raw = dataUrl, !raw.isEmpty else { return "" }
        return "\(MyceliumImageCache.cacheKey(for: raw)):\(displayName)"
    }

    public var body: some View {
        let cardBg = isFromMe ? Color.white.opacity(0.16) : palette.canvas
        let primaryInk = isFromMe ? Color.white : palette.inkPrimary
        let secondaryInk = isFromMe ? Color.white.opacity(0.8) : palette.inkSecondary
        let borderColor = isFromMe ? Color.white.opacity(0.24) : palette.hairline

        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 10)
                .fill(isFromMe ? Color.white.opacity(0.2) : palette.brandTint)
                .frame(width: 40, height: 40)
                .overlay(
                    Image(systemName: MyceliumMediaHelpers.fileIconName(mime: mime, filename: filename))
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(isFromMe ? Color.white : palette.brandPrimary)
                )
            VStack(alignment: .leading, spacing: 2) {
                Text(displayName)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(primaryInk)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if let sizeLabel {
                    Text(sizeLabel)
                        .font(.system(size: 11.5))
                        .foregroundStyle(secondaryInk)
                }
            }
            Spacer(minLength: 4)
            if let fileURL {
                ShareLink(item: fileURL) {
                    Image(systemName: "square.and.arrow.up")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(isFromMe ? Color.white : palette.brandPrimary)
                        .frame(width: 34, height: 34)
                        .background(Circle().fill(isFromMe ? Color.white.opacity(0.18) : palette.brandTint))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Share \(displayName)")
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 12).fill(cardBg))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(borderColor, lineWidth: 1))
        .task(id: cacheKey) {
            fileURL = await MyceliumMediaFileCache.shared.fileURL(forDataUrl: dataUrl, mime: mime, filename: filename)
        }
    }
}

public struct MyceliumPostMediaView: View {
    let dataUrl: String, mime: String?, kind: String?, filename: String?, sizeBytes: Int?
    let maxHeight: CGFloat, cornerRadius: CGFloat, palette: MyceliumPalette
    var bordered: Bool = true
    var isFromMe: Bool = false
    let onOpenImage: () -> Void

    public var body: some View {
        if MyceliumMediaHelpers.isVideo(kind: kind, mime: mime, dataUrl: dataUrl) {
            MyceliumVideoPlayerView(
                dataUrl: dataUrl, mime: mime, filename: filename,
                maxHeight: maxHeight, cornerRadius: cornerRadius, palette: palette, isFromMe: isFromMe
            )
        } else if MyceliumMediaHelpers.isFile(kind: kind, mime: mime, dataUrl: dataUrl) {
            MyceliumFileAttachmentCard(
                dataUrl: dataUrl, mime: mime, filename: filename, sizeBytes: sizeBytes,
                palette: palette, isFromMe: isFromMe
            )
        } else {
            MyceliumMediaThumb(
                dataUrl: dataUrl, maxHeight: maxHeight, cornerRadius: cornerRadius,
                palette: palette, bordered: bordered, onTap: onOpenImage
            )
        }
    }
}

private final class MyceliumLocalTimeFormatter: @unchecked Sendable {
    static let shared = MyceliumLocalTimeFormatter()
    private let lock = NSLock()
    private let shortTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .short
        return f
    }()
    private let chatDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MMM d"
        return f
    }()
    private let eventDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "EEE, MMM d"
        return f
    }()

    private init() {}

    func formatChatTime(displayTimestampMs: UInt64?, fallback: String) -> String {
        guard let ms = displayTimestampMs, ms > 0 else { return fallback }
        let date = Date(timeIntervalSince1970: TimeInterval(ms) / 1000.0)
        let tz = TimeZone.current
        let locale = Locale.current
        var calendar = Calendar.current
        calendar.timeZone = tz
        let isToday = calendar.isDate(date, inSameDayAs: Date())

        lock.lock()
        defer { lock.unlock() }
        shortTimeFormatter.timeZone = tz
        shortTimeFormatter.locale = locale
        let timePart = shortTimeFormatter.string(from: date)
        if isToday {
            return timePart
        }
        chatDateFormatter.timeZone = tz
        chatDateFormatter.locale = locale
        let datePart = chatDateFormatter.string(from: date)
        return "\(datePart), \(timePart)"
    }

    func formatEventTime(startsUnixS: UInt64?, fallback: String) -> String {
        guard let unixS = startsUnixS, unixS > 0 else { return fallback }
        let date = Date(timeIntervalSince1970: TimeInterval(unixS))
        let tz = TimeZone.current
        let locale = Locale.current

        lock.lock()
        defer { lock.unlock() }
        eventDateFormatter.timeZone = tz
        eventDateFormatter.locale = locale
        shortTimeFormatter.timeZone = tz
        shortTimeFormatter.locale = locale
        let datePart = eventDateFormatter.string(from: date)
        let timePart = shortTimeFormatter.string(from: date)
        return "\(datePart) · \(timePart)"
    }
}

public func formatLocalChatTime(displayTimestampMs: UInt64?, fallback: String) -> String {
    MyceliumLocalTimeFormatter.shared.formatChatTime(displayTimestampMs: displayTimestampMs, fallback: fallback)
}

public func formatLocalEventTime(startsUnixS: UInt64?, fallback: String) -> String {
    MyceliumLocalTimeFormatter.shared.formatEventTime(startsUnixS: startsUnixS, fallback: fallback)
}

public struct MyceliumQrMatrixCanvasView: View {
    public let matrix: QrMatrixPayload
    public let accessibilityLabelText: String

    public init(matrix: QrMatrixPayload, accessibilityLabelText: String = "QR Code") {
        self.matrix = matrix
        self.accessibilityLabelText = accessibilityLabelText
    }

    public var body: some View {
        Canvas { ctx, size in
            let total = CGFloat(matrix.size + matrix.quietZone * 2)
            guard total > 0 else { return }
            let cell = min(size.width, size.height) / total
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Color(hex: 0xFFFFFF)))
            for row in 0..<matrix.size {
                for col in 0..<matrix.size where matrix.isDark(row: row, col: col) {
                    ctx.fill(
                        Path(CGRect(
                            x: CGFloat(col + matrix.quietZone) * cell,
                            y: CGFloat(row + matrix.quietZone) * cell,
                            width: cell + 0.35,
                            height: cell + 0.35
                        )),
                        with: .color(Color(hex: 0x0F1419))
                    )
                }
            }
        }
        .accessibilityLabel(accessibilityLabelText)
    }
}

// MARK: - QR Scanner-Friendly Brightness & Idle Timer Boost (`#if os(iOS)`)

#if os(iOS)
private struct QrScannerFriendlyBrightnessModifier: ViewModifier {
    let active: Bool
    @State private var isBoosted = false
    @State private var savedBrightness: CGFloat = UIScreen.main.brightness
    @State private var savedIdleTimerDisabled: Bool = false

    func body(content: Content) -> some View {
        content
            .onAppear {
                if active { engageBoostIfNeeded() }
            }
            .onChange(of: active) { nowActive in
                if nowActive { engageBoostIfNeeded() } else { restoreIfBoosted() }
            }
            .onDisappear {
                restoreIfBoosted()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                restoreIfBoosted()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
                restoreIfBoosted()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
                if active { engageBoostIfNeeded() }
            }
    }

    private func engageBoostIfNeeded() {
        guard !isBoosted else { return }
        savedBrightness = UIScreen.main.brightness
        savedIdleTimerDisabled = UIApplication.shared.isIdleTimerDisabled
        isBoosted = true
        UIApplication.shared.isIdleTimerDisabled = true
        UIScreen.main.brightness = 1.0
    }

    private func restoreIfBoosted() {
        guard isBoosted else { return }
        isBoosted = false
        UIScreen.main.brightness = savedBrightness
        UIApplication.shared.isIdleTimerDisabled = savedIdleTimerDisabled
    }
}
#endif

public extension View {
    @ViewBuilder
    func qrScannerFriendlyBrightness(active: Bool = true) -> some View {
        #if os(iOS)
        self.modifier(QrScannerFriendlyBrightnessModifier(active: active))
        #else
        self
        #endif
    }
}

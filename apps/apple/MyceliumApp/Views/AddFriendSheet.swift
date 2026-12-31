// SPDX-License-Identifier: AGPL-3.0-or-later
// AddFriendSheet — Top-Bar `Pair | AirShare` Nearby Connection & Ephemeral Sharing

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct AddFriendSheet: View {
    public enum TopTab: String, CaseIterable, Identifiable {
        case pair = "Pair", airShare = "AirShare"
        public var id: String { rawValue }
    }

    @EnvironmentObject private var store: MyceliumStore
    @EnvironmentObject private var endpointMonitor: AppleEndpointMonitor
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public var initialTopTab: TopTab = .pair

    enum AddFriendMode: String, CaseIterable, Identifiable { case qrCode = "QR Code", sound = "Sound", link = "Link"; var id: String { rawValue } }
    enum QrSubTab: String, CaseIterable, Identifiable { case myCode = "My Code", scanCode = "Scan Code"; var id: String { rawValue } }

    @ObservedObject private var airShareManager = AppleProximityAirShareManager.shared
    @StateObject private var sonicEngine = SonicPairAudioEngine()

    @State private var topTab: TopTab = .pair
    @State private var selectedMode: AddFriendMode = .qrCode
    @State private var qrSubTab: QrSubTab = .myCode
    @State private var pastedInviteLink = ""
    @State private var linkFeedbackMessage: String?
    @State private var connectedFriendName: String?
    @State private var connectedFriend: MyceliumFriend?
    @State private var isRotatingInviteCode = false
    @State private var hasClipboardStrings = false
    @State private var isManualTransferLinkExpanded = false
    @State private var didActivateProximity = false

    private struct ExportedShareItem: Identifiable {
        let id = UUID()
        let fileUrl: URL
    }

    // AirShare Send/Receive UI state
    @State private var airShareReceiverUri = ""
    @State private var showAirShareScanner = false
    @State private var airSharePhotoItem: PhotosPickerItem?
    @State private var airShareFileImporter = false
    @State private var airShareStagedItems: [MyceliumPendingAttachment] = []
    @State private var lastCreatedOfferEnvelope: String?
    @State private var lastCreatedOfferSas: String?
    @State private var showShareOfferSheet = false
    @State private var showShareReceiveQrSheet = false
    @State private var exportedShareItem: ExportedShareItem?
    @State private var exportingItemIds: Set<String> = []
    @State private var pastedOfferEnvelope = ""
    @State private var airShareError: String?
    @State private var isBusyAirShare = false
    @State private var isTogglingReceive = false
    @State private var isReceivingManualEnvelope = false
    @State private var busyOfferIds: Set<String> = []
    @State private var isRedeemingScan = false
    @State private var pairScanRearmToken: UInt64 = 0
    @State private var nowUnixS = UInt64(Date().timeIntervalSince1970)
    @State private var didTriggerWindowExpiryStop = false

    public init(initialTopTab: TopTab = .pair) {
        self.initialTopTab = initialTopTab
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }
    private var shouldBoostQrBrightness: Bool {
        guard connectedFriendName == nil else { return false }
        if topTab == .pair && selectedMode == .qrCode && qrSubTab == .myCode {
            return true
        }
        if topTab == .airShare && (store.airshareState.receiveWindow?.active == true) {
            return true
        }
        return false
    }

    public var body: some View {
        NavigationStack {
            VStack(spacing: 14) {
                if let friendName = connectedFriendName {
                    peakConnectionCelebrationView(friendName: friendName)
                } else {
                    Picker("Mode", selection: $topTab) {
                        ForEach(TopTab.allCases) { Text($0.rawValue).tag($0) }
                    }.pickerStyle(.segmented).padding(.horizontal, 20).padding(.top, 8)

                    if topTab == .pair {
                        pairTabContent
                    } else {
                        airShareTabContent
                    }
                }
                Spacer(minLength: 8)
            }
            .background(palette.elevated)
            .qrScannerFriendlyBrightness(active: shouldBoostQrBrightness)
            .navigationTitle(topTab == .pair ? "Add a Friend" : "AirShare")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } } }
            .onAppear {
                refreshClipboardAvailabilityFlag()
                if !didActivateProximity {
                    didActivateProximity = true
                    store.setProximityDiscoveryActive(true)
                }
            }
            .task {
                topTab = initialTopTab
                refreshClipboardAvailabilityFlag()
                if let pendingQr = store.pendingAirShareQrUri, !pendingQr.isEmpty {
                    topTab = .airShare
                    airShareReceiverUri = pendingQr
                    store.pendingAirShareQrUri = nil
                }
                if store.currentInviteUri.isEmpty { await store.refreshInviteTicket() }
                _ = await store.airshareStatus()
                endpointMonitor.startNearbyDiscovery(
                    displayName: store.profile.displayName.isEmpty ? "Mycelium Friend" : store.profile.displayName,
                    inviteUriProvider: { store.currentInviteUri },
                    onInviteReceived: { handleScannedOrReceivedInvite($0) }
                )
            }
            .task(id: "\(topTab.rawValue):\(store.airshareState.receiveWindow?.active == true)") {
                if topTab == .airShare {
                    _ = await store.airshareStatus()
                }
                while !Task.isCancelled && (topTab == .airShare || store.airshareState.receiveWindow?.active == true) {
                    let currentNow = UInt64(Date().timeIntervalSince1970)
                    nowUnixS = currentNow
                    if let win = store.airshareState.receiveWindow,
                       win.active,
                       !didTriggerWindowExpiryStop,
                       win.expiresAtUnixS > 0,
                       currentNow >= win.expiresAtUnixS {
                        didTriggerWindowExpiryStop = true
                        airShareManager.stopProximity()
                        await store.airshareReceiveStop()
                    }
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                }
            }
            .onChange(of: topTab) { nextTab in
                if nextTab != .pair {
                    sonicEngine.stopPlayback()
                    sonicEngine.stopListening()
                }
            }
            .onChange(of: selectedMode) { nextMode in
                if nextMode != .sound {
                    sonicEngine.stopPlayback()
                    sonicEngine.stopListening()
                }
            }
            .onChange(of: connectedFriendName) { friendName in
                if friendName != nil {
                    sonicEngine.stopPlayback()
                    sonicEngine.stopListening()
                }
            }
            .onChange(of: store.airshareState.activeTransfers) { transfers in
                airShareManager.handleTransfersUpdated(transfers)
            }
            .onChange(of: store.airshareState.receiveWindow?.expiresAtUnixS) { _ in
                didTriggerWindowExpiryStop = false
            }
            .onChange(of: store.airshareState.receiveWindow?.active) { isActive in
                if isActive != true {
                    didTriggerWindowExpiryStop = false
                }
            }
            .onDisappear {
                sonicEngine.stopPlayback()
                sonicEngine.stopListening()
                endpointMonitor.stopNearbyDiscovery()
                airShareManager.stopProximity()
                let hasStreamingInbound = store.airshareState.activeTransfers.contains { tx in
                    !tx.completed && (tx.direction ?? "").lowercased() != "outbound"
                }
                if store.airshareState.receiveWindow?.active == true && !hasStreamingInbound {
                    Task { await store.airshareReceiveStop() }
                }
                if didActivateProximity {
                    didActivateProximity = false
                    store.setProximityDiscoveryActive(false)
                }
            }
            .sheet(isPresented: $showShareOfferSheet) {
                if let env = lastCreatedOfferEnvelope {
                    MyceliumActivityShareSheet(activityItems: [env]) {
                        showShareOfferSheet = false
                    }
                }
            }
            .sheet(isPresented: $showShareReceiveQrSheet) {
                if let qr = store.airshareState.receiveWindow?.qrUri {
                    MyceliumActivityShareSheet(activityItems: [qr]) {
                        showShareReceiveQrSheet = false
                    }
                }
            }
            .sheet(item: $exportedShareItem) { exported in
                MyceliumActivityShareSheet(activityItems: [exported.fileUrl]) {
                    exportedShareItem = nil
                }
            }
            .fileImporter(isPresented: $airShareFileImporter, allowedContentTypes: [.item]) { result in
                if case .success(let url) = result {
                    Task {
                        switch await MyceliumMediaHelpers.loadImportedFileOutcome(from: url) {
                        case .loaded(let att): airShareStagedItems.append(att)
                        case .tooLarge: store.showToast("File is too large (max 64 MB).")
                        case .failed: store.showToast("Couldn't open that file.")
                        }
                    }
                }
            }
        }
    }

    private func peakConnectionCelebrationView(friendName: String) -> some View {
        let resolvedFriend = connectedFriend
            ?? store.lastConnectedFriendId.flatMap { store.friendProfile(for: $0) }
            ?? store.friends.first(where: { $0.displayName.caseInsensitiveCompare(friendName) == .orderedSame })
        return VStack(spacing: 18) {
            Spacer()
            ZStack(alignment: .bottomTrailing) {
                Circle()
                    .stroke(palette.repostEmerald.opacity(0.32), lineWidth: 5)
                    .frame(width: 96, height: 96)
                MyceliumAvatarView(
                    name: resolvedFriend?.displayName ?? friendName,
                    dataUrl: resolvedFriend?.avatarDataUrl,
                    colorHex: resolvedFriend?.avatarColorHex,
                    rootId: resolvedFriend?.rootId ?? resolvedFriend?.id,
                    size: 82,
                    showOnlineDot: false,
                    palette: palette
                )
                Circle()
                    .fill(palette.repostEmerald)
                    .frame(width: 28, height: 28)
                    .overlay(
                        Image(systemName: "checkmark")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(Color.white)
                    )
                    .overlay(Circle().stroke(palette.elevated, lineWidth: 2.5))
            }
            Text("\(friendName) connected!")
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(palette.inkPrimary)
                .multilineTextAlignment(.center)
            if let handle = resolvedFriend?.handle, !handle.isEmpty {
                MyceliumHandleText(handle: handle, shortTag: resolvedFriend?.shortTag)
                    .font(.system(size: 14))
            }
            HStack(spacing: 12) {
                Button {
                    let target = resolvedFriend
                    dismiss()
                    if let target {
                        store.openDirectMessage(with: target)
                    } else {
                        store.selectTab(.messages)
                    }
                } label: {
                    Label("Say hello", systemImage: "bubble.left.and.bubble.right.fill")
                        .font(.system(size: 15.5, weight: .bold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 22)
                        .frame(minHeight: 48)
                        .background(Capsule().fill(palette.brandPrimary))
                }
                .buttonStyle(.plain)

                Button { dismiss() } label: {
                    Text("Done")
                        .font(.system(size: 15.5, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                        .padding(.horizontal, 22)
                        .frame(minHeight: 48)
                        .background(Capsule().stroke(palette.hairline, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
            .padding(.top, 4)
            Spacer()
        }
        .padding(24)
    }

    // MARK: - Pair Tab

    private var pairTabContent: some View {
        VStack(spacing: 16) {
            Picker("Connection Method", selection: $selectedMode) {
                ForEach(AddFriendMode.allCases) { Text($0.rawValue).tag($0) }
            }.pickerStyle(.segmented).padding(.horizontal, 20)
            switch selectedMode {
            case .qrCode: qrCodeModeView
            case .sound: soundModeView
            case .link: linkModeView
            }
            if !endpointMonitor.nearbyFriends.isEmpty { nearbyPeopleStrip }
        }
    }

    private var qrCodeModeView: some View {
        VStack(spacing: 16) {
            HStack(spacing: 6) {
                ForEach(QrSubTab.allCases) { tab in
                    Button { qrSubTab = tab } label: {
                        Text(tab.rawValue).font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(qrSubTab == tab ? palette.inkPrimary : palette.inkSecondary)
                            .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(qrSubTab == tab ? palette.canvas : Color.clear))
                    }.buttonStyle(.plain)
                }
            }.padding(4).background(Capsule().fill(palette.subtle)).padding(.horizontal, 20)

            if qrSubTab == .myCode {
                VStack(spacing: 14) {
                    MyceliumAvatarView(name: store.profile.displayName.isEmpty ? "You" : store.profile.displayName, dataUrl: store.profile.avatarDataUrl, colorHex: store.profile.avatarColorHex, rootId: store.profile.rootId, size: 48, palette: palette)
                    Text(store.profile.displayName.isEmpty ? "My Code" : store.profile.displayName).font(.system(size: 17, weight: .bold)).foregroundStyle(Color(hex: 0x0F1419))
                    if let matrix = store.currentInviteQr {
                        MyceliumQrMatrixCanvasView(matrix: matrix, accessibilityLabelText: "Friend QR Code").frame(width: 210, height: 210)
                    } else {
                        RoundedRectangle(cornerRadius: 12).fill(Color(hex: 0xF7F9FB)).frame(width: 210, height: 210)
                            .overlay(Text("Preparing your code...").font(.system(size: 13)).foregroundStyle(Color(hex: 0x536471)))
                    }
                    Text("Ask your friend to point their camera here").font(.system(size: 13)).foregroundStyle(Color(hex: 0x536471)).multilineTextAlignment(.center)
                    Button {
                        guard !isRotatingInviteCode else { return }
                        isRotatingInviteCode = true
                        Task {
                            _ = await store.rotateInviteTicket()
                            isRotatingInviteCode = false
                        }
                    } label: {
                        HStack(spacing: 6) {
                            if isRotatingInviteCode {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "arrow.triangle.2.circlepath").font(.system(size: 13.5, weight: .semibold))
                            }
                            Text(isRotatingInviteCode ? "Rotating..." : "Rotate Code").font(.system(size: 14, weight: .semibold))
                        }
                        .foregroundStyle(palette.brandPrimary)
                        .padding(.horizontal, 16)
                        .frame(minHeight: 38)
                        .background(Capsule().fill(palette.brandTint))
                    }
                    .buttonStyle(.plain)
                    .disabled(isRotatingInviteCode)
                }.padding(20).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).fill(Color(hex: 0xFFFFFF)))
                    .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).stroke(palette.hairline, lineWidth: 1)).padding(.horizontal, 24)
            } else {
                ZStack {
                    CameraQrScannerRepresentable(rearmToken: pairScanRearmToken) { handleScannedOrReceivedInvite($0) }
                        .frame(height: 290)
                        .clipShape(RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl))
                    RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl).stroke(Color.white, lineWidth: 3).frame(width: 220, height: 220)
                }.padding(.horizontal, 20)
                Text(isRedeemingScan ? "Connecting..." : "Point your camera at a friend's Mycelium code")
                    .font(.system(size: 14))
                    .foregroundStyle(palette.inkSecondary)
                if let msg = linkFeedbackMessage {
                    Text(msg).font(.system(size: 13)).foregroundStyle(palette.likeRose).multilineTextAlignment(.center).padding(.horizontal, 24)
                }
            }
        }
    }

    private var soundModeView: some View {
        let level = CGFloat(sonicEngine.rmsLevel)
        let isDecoding = sonicEngine.isDecodingPulse
        let haloColor = isDecoding ? palette.repostEmerald : palette.brandPrimary
        let activeAudio = sonicEngine.isListening || sonicEngine.isPlayingChime
        let innerScale: CGFloat = reduceMotion ? 1.0 : (activeAudio ? (1.10 + level * 0.42 + (isDecoding ? 0.14 : 0.0)) : 1.0)
        let outerScale: CGFloat = reduceMotion ? 1.0 : (activeAudio ? (1.22 + level * 0.68 + (isDecoding ? 0.24 : 0.0)) : 1.0)

        return VStack(spacing: 18) {
            ZStack {
                if activeAudio {
                    Circle()
                        .stroke(haloColor.opacity(isDecoding ? 0.48 : (0.16 + Double(level) * 0.28)), lineWidth: isDecoding ? 3.0 : 2.0)
                        .frame(width: 88, height: 88)
                        .scaleEffect(outerScale)
                        .animation(.easeOut(duration: 0.14), value: outerScale)
                        .animation(.easeOut(duration: 0.16), value: isDecoding)

                    Circle()
                        .fill(haloColor.opacity(isDecoding ? 0.24 : (0.10 + Double(level) * 0.22)))
                        .frame(width: 88, height: 88)
                        .scaleEffect(innerScale)
                        .animation(.easeOut(duration: 0.12), value: innerScale)
                        .animation(.easeOut(duration: 0.16), value: isDecoding)
                }

                Circle()
                    .fill(isDecoding ? palette.repostEmerald.opacity(0.18) : palette.brandTint)
                    .frame(width: 84, height: 84)
                    .overlay(
                        Circle()
                            .stroke(isDecoding ? palette.repostEmerald : Color.clear, lineWidth: 2)
                    )
                    .overlay(
                        Image(systemName: activeAudio ? "waveform.circle.fill" : "waveform")
                            .font(.system(size: 36, weight: .semibold))
                            .foregroundStyle(isDecoding ? palette.repostEmerald : palette.brandPrimary)
                    )
            }
            .frame(width: 148, height: 148)
            .padding(.top, 4)

            Text("Connect with Nearby Sound").font(.system(size: 20, weight: .bold)).foregroundStyle(palette.inkPrimary)
            Text(sonicEngine.statusHint).font(.system(size: 14)).foregroundStyle(palette.inkSecondary).multilineTextAlignment(.center).padding(.horizontal, 28)
            HStack(spacing: 12) {
                Button { sonicEngine.playInviteChime(uri: store.currentInviteUri) } label: {
                    Label(sonicEngine.isPlayingChime ? "Playing..." : "Play My Sound", systemImage: "speaker.wave.2.fill").font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Color.white).padding(.horizontal, 18).frame(minHeight: 48).background(Capsule().fill(palette.brandPrimary))
                }.buttonStyle(.plain)
                Button {
                    if sonicEngine.isListening { sonicEngine.stopListening() } else { sonicEngine.startListening { handleScannedOrReceivedInvite($0) } }
                } label: {
                    Label(sonicEngine.isListening ? "Stop Listening" : "Listen", systemImage: "mic.fill").font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(palette.brandPrimary).padding(.horizontal, 18).frame(minHeight: 48).background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain)
            }
            if let msg = linkFeedbackMessage {
                Text(msg).font(.system(size: 13)).foregroundStyle(palette.likeRose).multilineTextAlignment(.center).padding(.horizontal, 24)
            }
        }.padding(.horizontal, 20)
    }

    private var linkModeView: some View {
        VStack(alignment: .leading, spacing: 14) {
            if !store.currentInviteUri.isEmpty || !store.inviteShareUrl.isEmpty {
                ShareLink(item: store.composedViralInviteShareText()) {
                    HStack(spacing: 8) {
                        Image(systemName: "square.and.arrow.up")
                        Text("Share Invite").font(.system(size: 15.5, weight: .bold))
                    }
                    .foregroundStyle(Color.white)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(Capsule().fill(palette.brandPrimary))
                }.buttonStyle(.plain)
            }
            Button {
                guard !isRotatingInviteCode else { return }
                isRotatingInviteCode = true
                Task {
                    _ = await store.rotateInviteTicket()
                    isRotatingInviteCode = false
                }
            } label: {
                HStack(spacing: 6) {
                    if isRotatingInviteCode {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath").font(.system(size: 14, weight: .semibold))
                    }
                    Text(isRotatingInviteCode ? "Rotating..." : "Rotate Code").font(.system(size: 15, weight: .semibold))
                }
                .foregroundStyle(palette.brandPrimary)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(Capsule().fill(palette.brandTint))
            }
            .buttonStyle(.plain)
            .disabled(isRotatingInviteCode)

            if hasClipboardStrings {
                Button {
                    connectFromCopiedClipboardOnUserTap()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "doc.on.clipboard")
                            .font(.system(size: 14, weight: .semibold))
                        Text("Connect from copied invite")
                            .font(.system(size: 14, weight: .semibold))
                    }
                    .foregroundStyle(palette.brandPrimary)
                    .padding(.horizontal, 16)
                    .frame(maxWidth: .infinity, minHeight: 42)
                    .background(Capsule().stroke(palette.brandPrimary.opacity(0.45), lineWidth: 1.5))
                }
                .buttonStyle(.plain)
                .disabled(isRedeemingScan)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Add from a friend's link").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                TextField("Paste invite link here", text: $pastedInviteLink).textFieldStyle(.plain).padding(14)
                    .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle)).foregroundStyle(palette.inkPrimary)
                if let msg = linkFeedbackMessage { Text(msg).font(.system(size: 13)).foregroundStyle(palette.likeRose) }
                Button { handleScannedOrReceivedInvite(pastedInviteLink) } label: {
                    Text(isRedeemingScan ? "Connecting..." : "Connect").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.brandPrimary)
                        .frame(maxWidth: .infinity, minHeight: 44).background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain).disabled(isRedeemingScan || pastedInviteLink.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }.padding(.horizontal, 20)
        .onAppear { refreshClipboardAvailabilityFlag() }
    }

    private var nearbyPeopleStrip: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Nearby right now").font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.inkSecondary)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 10) {
                    ForEach(endpointMonitor.nearbyFriends) { person in
                        Button { endpointMonitor.inviteNearbyFriend(person) } label: {
                            HStack(spacing: 8) {
                                MyceliumAvatarView(name: person.peerDisplayName, rootId: person.peerId, size: 28, showOnlineDot: true, palette: palette)
                                Text(person.peerDisplayName).font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                            }.padding(.horizontal, 12).padding(.vertical, 8).background(Capsule().fill(palette.subtle))
                        }.buttonStyle(.plain)
                    }
                }
            }
        }.padding(.horizontal, 20)
    }

    // MARK: - AirShare Tab (Zero-Relationship Nearby Sharing)

    private var airShareTabContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                receiveNearbySection

                if !store.airshareState.pendingOffers.isEmpty {
                    pendingOffersSection
                }

                if !store.airshareState.activeTransfers.isEmpty {
                    activeTransfersSection
                }

                if !store.airshareState.completedItems.isEmpty {
                    completedItemsSection
                }

                sendNearbySection
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 20)
        }
    }

    private var receiveNearbySection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Receive Nearby", systemImage: "antenna.radiowaves.left.and.right")
                    .font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)
                Spacer()
                if let win = store.airshareState.receiveWindow, win.active {
                    let remaining = win.expiresAtUnixS > nowUnixS ? win.expiresAtUnixS - nowUnixS : 0
                    let mins = remaining / 60
                    let secs = remaining % 60
                    Text(String(format: "Listening... %d:%02d", mins, secs))
                        .font(.system(size: 12.5, weight: .bold, design: .monospaced))
                        .foregroundStyle(palette.repostEmerald)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(Capsule().fill(palette.repostEmerald.opacity(0.14)))
                        .onChange(of: nowUnixS) { current in
                            if !didTriggerWindowExpiryStop && win.expiresAtUnixS > 0 && current >= win.expiresAtUnixS {
                                didTriggerWindowExpiryStop = true
                                airShareManager.stopProximity()
                                Task { await store.airshareReceiveStop() }
                            }
                        }
                }
            }

            if let win = store.airshareState.receiveWindow, win.active {
                VStack(spacing: 12) {
                    VStack(spacing: 4) {
                        Text("Verification Code").font(.system(size: 12, weight: .semibold)).foregroundStyle(palette.inkSecondary)
                        Text(win.sasCode)
                            .font(.system(size: 24, weight: .bold, design: .monospaced))
                            .foregroundStyle(palette.inkPrimary)
                    }
                    if let matrix = resolvedAirShareQrMatrix(for: win) {
                        MyceliumQrMatrixCanvasView(matrix: matrix, accessibilityLabelText: "Nearby Receive QR Code")
                            .frame(width: 176, height: 176)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 12).fill(Color.white))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                    } else if !win.qrUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        RoundedRectangle(cornerRadius: 12)
                            .fill(Color.white)
                            .frame(width: 196, height: 196)
                            .overlay(ProgressView())
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                    }
                    HStack(spacing: 8) {
                        Button {
                            copyTextToPasteboard(win.qrUri, toast: "Receive link copied")
                        } label: {
                            Label("Copy Link", systemImage: "doc.on.doc")
                                .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(palette.brandTint))
                        }.buttonStyle(.plain)
                        Button { showShareReceiveQrSheet = true } label: {
                            Label("Share", systemImage: "square.and.arrow.up")
                                .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(palette.brandTint))
                        }.buttonStyle(.plain)
                        Button(role: .destructive) {
                            guard !isTogglingReceive else { return }
                            isTogglingReceive = true
                            airShareManager.stopProximity()
                            Task {
                                defer { isTogglingReceive = false }
                                await store.airshareReceiveStop()
                            }
                        } label: {
                            Text(isTogglingReceive ? "Stopping..." : "Stop").font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.likeRose)
                                .padding(.horizontal, 14).frame(minHeight: 38).background(Capsule().stroke(palette.likeRose.opacity(0.4), lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .disabled(isTogglingReceive)
                    }

                    DisclosureGroup("Paste transfer link manually", isExpanded: $isManualTransferLinkExpanded) {
                        HStack(spacing: 8) {
                            TextField("Paste incoming offer...", text: $pastedOfferEnvelope)
                                .textFieldStyle(.plain).font(.system(size: 13))
                                .padding(.horizontal, 10).frame(height: 36)
                                .background(RoundedRectangle(cornerRadius: 10).fill(palette.canvas))
                            Button(isReceivingManualEnvelope ? "..." : "Receive") {
                                guard !isReceivingManualEnvelope else { return }
                                let env = pastedOfferEnvelope
                                guard !env.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
                                isReceivingManualEnvelope = true
                                pastedOfferEnvelope = ""
                                Task {
                                    defer { isReceivingManualEnvelope = false }
                                    _ = await store.airshareOfferReceive(envelopeBase64: env)
                                }
                            }
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Color.white)
                            .padding(.horizontal, 12).frame(height: 36)
                            .background(Capsule().fill(palette.brandPrimary))
                            .buttonStyle(.plain)
                            .disabled(isReceivingManualEnvelope || pastedOfferEnvelope.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        .padding(.top, 6)
                    }
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(palette.inkSecondary)
                }
            } else {
                Button {
                    guard !isTogglingReceive else { return }
                    isTogglingReceive = true
                    didTriggerWindowExpiryStop = false
                    Task {
                        defer { isTogglingReceive = false }
                        let hints = airShareManager.localBearerHints()
                        if let win = await store.airshareReceiveStart(ttlSecs: 300, bearerHints: hints) {
                            airShareManager.startProximityReceive(sasLabel: win.sasCode) { env in
                                Task { _ = await store.airshareOfferReceive(envelopeBase64: env) }
                            }
                        }
                    }
                } label: {
                    Label(isTogglingReceive ? "Starting..." : "Receive Nearby", systemImage: "wave.3.right.circle.fill")
                        .font(.system(size: 14.5, weight: .bold)).foregroundStyle(Color.white)
                        .frame(maxWidth: .infinity, minHeight: 44).background(Capsule().fill(isTogglingReceive ? palette.inkTertiary : palette.brandPrimary))
                }
                .buttonStyle(.plain)
                .disabled(isTogglingReceive)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private var pendingOffersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Pending Offers").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary)
            ForEach(store.airshareState.pendingOffers) { offer in
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Code: \(offer.sasCode)")
                            .font(.system(size: 14, weight: .bold, design: .monospaced)).foregroundStyle(palette.brandPrimary)
                        Spacer()
                        let count = max(offer.itemCount, offer.items.count)
                        Text("\(count) \(count == 1 ? "item" : "items") · \(ByteCountFormatter.string(fromByteCount: Int64(offer.totalBytes), countStyle: .file))")
                            .font(.system(size: 12.5)).foregroundStyle(palette.inkSecondary)
                    }
                    let summary = pendingOfferLabel(for: offer)
                    if !summary.isEmpty {
                        Text(summary)
                            .font(.system(size: 13, weight: .medium)).foregroundStyle(palette.inkPrimary).lineLimit(2)
                    }
                    let isOfferBusy = busyOfferIds.contains(offer.transferId)
                    HStack(spacing: 10) {
                        Button {
                            guard !busyOfferIds.contains(offer.transferId) else { return }
                            busyOfferIds.insert(offer.transferId)
                            Task {
                                defer { busyOfferIds.remove(offer.transferId) }
                                _ = await store.airshareOfferAccept(transferId: offer.transferId)
                                if let hotspot = offer.preferredBearers.first(where: { $0.kind == "ephemeral_hotspot" }),
                                   let ssid = hotspot.ssid, let pass = hotspot.passphrase {
                                    _ = await airShareManager.joinEphemeralHotspot(ssid: ssid, passphrase: pass)
                                }
                            }
                        } label: {
                            Text(isOfferBusy ? "Working..." : "Accept").font(.system(size: 14, weight: .bold)).foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(isOfferBusy ? palette.inkTertiary : palette.repostEmerald))
                        }
                        .buttonStyle(.plain)
                        .disabled(isOfferBusy)
                        Button(role: .destructive) {
                            guard !busyOfferIds.contains(offer.transferId) else { return }
                            busyOfferIds.insert(offer.transferId)
                            Task {
                                defer { busyOfferIds.remove(offer.transferId) }
                                _ = await store.airshareOfferDecline(transferId: offer.transferId)
                            }
                        } label: {
                            Text("Decline").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.likeRose)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().stroke(palette.likeRose.opacity(0.4), lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .disabled(isOfferBusy)
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.brandPrimary.opacity(0.35), lineWidth: 1))
            }
        }
    }

    private var activeTransfersSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Transfers").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary)
            ForEach(store.airshareState.activeTransfers) { tx in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text((tx.direction ?? "transfer").capitalized)
                            .font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        if let sas = tx.sasCode, !sas.isEmpty {
                            Text("· \(sas)").font(.system(size: 12.5, design: .monospaced)).foregroundStyle(palette.inkSecondary)
                        }
                        Spacer()
                        Text(tx.completed ? "Complete" : "\(Int(tx.fractionCompleted * 100))%")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(tx.completed ? palette.repostEmerald : palette.brandPrimary)
                    }
                    ProgressView(value: tx.fractionCompleted)
                        .tint(tx.completed ? palette.repostEmerald : palette.brandPrimary)
                }
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 14).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(palette.hairline, lineWidth: 1))
            }
        }
    }

    private var completedItemsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Received Items").font(.system(size: 15, weight: .bold)).foregroundStyle(palette.inkPrimary)
            ForEach(store.airshareState.completedItems) { item in
                let displayTitle = item.titleHint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Received file" : item.titleHint
                let isTextItem = item.textPreview != nil || item.mime.lowercased().hasPrefix("text/")
                let isExporting = exportingItemIds.contains(item.id)
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Image(systemName: MyceliumMediaHelpers.fileIconName(mime: item.mime, filename: displayTitle))
                            .foregroundStyle(palette.brandPrimary)
                        Text(displayTitle)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text(ByteCountFormatter.string(fromByteCount: Int64(item.byteLen), countStyle: .file))
                            .font(.system(size: 12.5))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    if !item.sasCode.isEmpty {
                        Text("Code: \(item.sasCode)")
                            .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    if let preview = item.textPreview, !preview.isEmpty {
                        Text(preview)
                            .font(.system(size: 13))
                            .foregroundStyle(palette.inkPrimary)
                            .lineLimit(6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 10).fill(palette.canvas))
                    }
                    HStack(spacing: 8) {
                        if isTextItem {
                            Button {
                                copyCompletedItemText(item)
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(palette.brandPrimary)
                                    .frame(maxWidth: .infinity, minHeight: 36)
                                    .background(Capsule().fill(palette.brandTint))
                            }
                            .buttonStyle(.plain)
                            .disabled(isExporting)
                        }
                        Button {
                            exportAndShareCompletedItem(item)
                        } label: {
                            Label(isExporting ? "Preparing..." : "Save / Share", systemImage: "square.and.arrow.up")
                                .font(.system(size: 13.5, weight: .bold))
                                .foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 36)
                                .background(Capsule().fill(palette.brandPrimary))
                        }
                        .buttonStyle(.plain)
                        .disabled(isExporting)
                    }
                }
                .padding(14)
                .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
            }
        }
    }

    private var activeNearbyReceivers: [MyceliumAirShareNearbyReceiver] {
        store.airshareState.nearbyReceivers.filter { rx in
            !rx.qrUri.isEmpty && (rx.expiresAtUnixS == 0 || rx.expiresAtUnixS > nowUnixS)
        }
    }

    private var sendNearbySection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Send Nearby", systemImage: "paperplane.fill")
                .font(.system(size: 16, weight: .bold)).foregroundStyle(palette.inkPrimary)

            if !activeNearbyReceivers.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Nearby receivers")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(palette.inkSecondary)
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(activeNearbyReceivers) { receiver in
                                let isSelected = airShareReceiverUri.trimmingCharacters(in: .whitespacesAndNewlines) == receiver.qrUri
                                Button {
                                    airShareReceiverUri = receiver.qrUri
                                    airShareError = nil
                                } label: {
                                    HStack(spacing: 6) {
                                        Image(systemName: isSelected ? "checkmark.circle.fill" : "wave.3.right")
                                            .font(.system(size: 12.5, weight: .bold))
                                        Text("Code \(receiver.sasCode)")
                                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                                    }
                                    .foregroundStyle(isSelected ? Color.white : palette.brandPrimary)
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 34)
                                    .background(Capsule().fill(isSelected ? palette.brandPrimary : palette.brandTint))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            }

            HStack(spacing: 8) {
                PhotosPicker(selection: $airSharePhotoItem, matching: .any(of: [.images, .videos])) {
                    Label("Photo/Video", systemImage: "photo")
                        .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                        .padding(.horizontal, 12).frame(minHeight: 38).background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain).onChange(of: airSharePhotoItem) { item in
                    guard let item else { return }
                    Task {
                        switch await MyceliumMediaHelpers.loadPickedAttachmentOutcome(from: item) {
                        case .loaded(let att): airShareStagedItems.append(att)
                        case .tooLarge: store.showToast("File is too large (max 64 MB).")
                        case .failed: store.showToast("Couldn't load that item.")
                        }
                    }
                }
                Button { airShareFileImporter = true } label: {
                    Label("File", systemImage: "doc")
                        .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                        .padding(.horizontal, 12).frame(minHeight: 38).background(Capsule().fill(palette.brandTint))
                }.buttonStyle(.plain)
                Button {
                    showAirShareScanner.toggle()
                    if showAirShareScanner {
                        airShareManager.startProximitySendScan()
                    }
                } label: {
                    Label(showAirShareScanner ? "Hide Scan" : "Scan QR", systemImage: "qrcode.viewfinder")
                        .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                        .padding(.horizontal, 12).frame(minHeight: 38).background(Capsule().stroke(palette.hairline, lineWidth: 1))
                }.buttonStyle(.plain)
            }

            if !airShareStagedItems.isEmpty {
                VStack(spacing: 6) {
                    ForEach(airShareStagedItems) { item in
                        HStack {
                            Image(systemName: MyceliumMediaHelpers.fileIconName(mime: item.mime, filename: item.filename))
                                .foregroundStyle(palette.brandPrimary)
                            Text(item.filename).font(.system(size: 13.5, weight: .medium)).foregroundStyle(palette.inkPrimary).lineLimit(1)
                            Spacer()
                            if let sz = MyceliumMediaHelpers.formattedSize(item.sizeBytes) {
                                Text(sz).font(.system(size: 12)).foregroundStyle(palette.inkSecondary)
                            }
                            Button { airShareStagedItems.removeAll { $0.id == item.id } } label: {
                                Image(systemName: "xmark.circle.fill").foregroundStyle(palette.inkTertiary)
                            }
                            .buttonStyle(.plain)
                            .disabled(isBusyAirShare)
                        }
                        .padding(.horizontal, 10).padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: 10).fill(palette.canvas))
                    }
                }
            }

            if showAirShareScanner {
                ZStack {
                    CameraQrScannerRepresentable(
                        shouldAcceptCode: { raw in
                            let clean = (MyceliumStore.extractCanonicalMyceliumUri(from: raw) ?? raw)
                                .trimmingCharacters(in: .whitespacesAndNewlines)
                            return clean.hasPrefix("myc://airshare/v1/")
                        },
                        onCodeScanned: { scanned in
                            let clean = (MyceliumStore.extractCanonicalMyceliumUri(from: scanned) ?? scanned)
                                .trimmingCharacters(in: .whitespacesAndNewlines)
                            if clean.hasPrefix("myc://airshare/v1/") {
                                airShareReceiverUri = clean
                                showAirShareScanner = false
                            }
                        }
                    )
                    .frame(height: 220)
                    .clipShape(RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl))
                    RoundedRectangle(cornerRadius: MyceliumTokens.radiusXl).stroke(Color.white, lineWidth: 2.5).frame(width: 175, height: 175)
                }
            }

            TextField("Paste nearby receive link...", text: $airShareReceiverUri, axis: .vertical)
                .lineLimit(1...3)
                .textFieldStyle(.plain)
                .font(.system(size: 13.5))
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(palette.hairline, lineWidth: 1))
                .foregroundStyle(palette.inkPrimary)

            if let airShareError {
                Text(airShareError).font(.system(size: 13)).foregroundStyle(palette.likeRose)
            }

            Button {
                sendAirShareOffer()
            } label: {
                Text(isBusyAirShare ? "Preparing..." : "Send Nearby")
                    .font(.system(size: 14.5, weight: .bold)).foregroundStyle(Color.white)
                    .frame(maxWidth: .infinity, minHeight: 42)
                    .background(Capsule().fill(canSendAirShare ? palette.brandPrimary : palette.inkTertiary))
            }
            .buttonStyle(.plain)
            .disabled(!canSendAirShare)

            if let env = lastCreatedOfferEnvelope {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Offer ready\(lastCreatedOfferSas.map { " (Code: \($0))" } ?? "")")
                        .font(.system(size: 13, weight: .semibold)).foregroundStyle(palette.repostEmerald)
                    HStack(spacing: 8) {
                        Button { showShareOfferSheet = true } label: {
                            Label("Share Sheet", systemImage: "square.and.arrow.up")
                                .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(Color.white)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(palette.brandPrimary))
                        }.buttonStyle(.plain)
                        Button {
                            copyTextToPasteboard(env, toast: "Offer copied")
                        } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                                .font(.system(size: 13.5, weight: .semibold)).foregroundStyle(palette.brandPrimary)
                                .frame(maxWidth: .infinity, minHeight: 38).background(Capsule().fill(palette.brandTint))
                        }.buttonStyle(.plain)
                    }
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 12).fill(palette.canvas))
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 16).fill(palette.subtle))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(palette.hairline, lineWidth: 1))
    }

    private var canSendAirShare: Bool {
        !airShareReceiverUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !airShareStagedItems.isEmpty
            && !isBusyAirShare
    }

    private func resolvedAirShareQrMatrix(for win: MyceliumAirShareReceiveWindow) -> QrMatrixPayload? {
        guard !win.qrUri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        return store.airshareQrMatrix
    }

    private func pendingOfferLabel(for offer: MyceliumAirSharePendingOffer) -> String {
        let itemLabels = offer.items.compactMap { item -> String? in
            let title = item.titleHint.trimmingCharacters(in: .whitespacesAndNewlines)
            if !title.isEmpty { return title }
            let mime = item.mime.trimmingCharacters(in: .whitespacesAndNewlines)
            return mime.isEmpty ? nil : mime
        }
        if !itemLabels.isEmpty { return itemLabels.joined(separator: ", ") }
        if !offer.mimeTypes.isEmpty { return offer.mimeTypes.joined(separator: ", ") }
        return ""
    }

    private func copyTextToPasteboard(_ text: String, toast: String) {
        guard !text.isEmpty else { return }
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #elseif canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
        store.showToast(toast)
    }

    private func copyCompletedItemText(_ item: MyceliumAirShareCompletedItem) {
        exportingItemIds.insert(item.id)
        Task {
            defer { exportingItemIds.remove(item.id) }
            if let exported = await store.airshareExportItem(transferId: item.transferId, cid: item.cid),
               let fullText = exported.textUtf8, !fullText.isEmpty {
                copyTextToPasteboard(fullText, toast: "Copied to clipboard")
            } else if let preview = item.textPreview, !preview.isEmpty {
                copyTextToPasteboard(preview, toast: "Copied to clipboard")
            } else {
                store.showToast("Couldn't copy text.")
            }
        }
    }

    private func exportAndShareCompletedItem(_ item: MyceliumAirShareCompletedItem) {
        exportingItemIds.insert(item.id)
        Task {
            defer { exportingItemIds.remove(item.id) }
            guard let exported = await store.airshareExportItem(transferId: item.transferId, cid: item.cid) else { return }
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("MyceliumAirShare-\(UUID().uuidString.prefix(8))", isDirectory: true)
            let tempUrl = tempDir.appendingPathComponent(exported.fileName)
            do {
                try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
                try exported.data.write(to: tempUrl, options: .atomic)
            } catch {
                store.showToast("Couldn't prepare file for saving.")
                return
            }
            #if canImport(AppKit) && !targetEnvironment(macCatalyst)
            let savePanel = NSSavePanel()
            savePanel.canCreateDirectories = true
            savePanel.nameFieldStringValue = exported.fileName
            if savePanel.runModal() == .OK, let destUrl = savePanel.url {
                do {
                    try exported.data.write(to: destUrl, options: .atomic)
                    store.showToast("Saved \(exported.fileName)")
                } catch {
                    store.showToast("Couldn't save file.")
                }
            }
            #else
            exportedShareItem = ExportedShareItem(fileUrl: tempUrl)
            #endif
        }
    }

    private func sendAirShareOffer() {
        guard !isBusyAirShare else { return }
        let uri = airShareReceiverUri.trimmingCharacters(in: .whitespacesAndNewlines)
        let stagedSnapshot = airShareStagedItems
        guard uri.hasPrefix("myc://airshare/v1/"), !stagedSnapshot.isEmpty else {
            airShareError = "Scan or paste a valid nearby receive link and choose at least one item."
            return
        }
        airShareError = nil
        isBusyAirShare = true
        let sentItemIds = Set(stagedSnapshot.map(\.id))
        let items = stagedSnapshot.map { (titleHint: $0.filename, mime: $0.mime, data: $0.data) }
        let hints = airShareManager.localBearerHints()
        Task {
            defer { isBusyAirShare = false }
            if let res = await store.airshareOfferCreate(receiverQrUri: uri, items: items, bearerHints: hints) {
                lastCreatedOfferEnvelope = res.envelopeBase64
                lastCreatedOfferSas = res.sasCode
                // Forward directly to any discovered local AirShare peer over AWDL or Multipeer
                for peer in airShareManager.discoveredPeers {
                    if peer.transportKind == "awdl" {
                        airShareManager.sendEnvelopeViaAwdl(peerId: peer.id, envelopeBase64: res.envelopeBase64)
                    } else if peer.transportKind == "multipeer" {
                        airShareManager.sendEnvelopeViaMultipeer(peer: peer, envelopeBase64: res.envelopeBase64)
                    }
                }
                airShareStagedItems.removeAll { sentItemIds.contains($0.id) }
                store.showToast("Share offer created")
            } else {
                airShareError = "Couldn't create share offer. Check that the link hasn't expired."
            }
        }
    }

    private func refreshClipboardAvailabilityFlag() {
        #if canImport(UIKit) && !os(macOS)
        hasClipboardStrings = UIPasteboard.general.hasStrings
        #elseif canImport(AppKit)
        hasClipboardStrings = !(NSPasteboard.general.pasteboardItems?.isEmpty ?? true)
        #endif
    }

    private func connectFromCopiedClipboardOnUserTap() {
        linkFeedbackMessage = nil
        let rawClipboard: String? = {
            #if canImport(UIKit)
            return UIPasteboard.general.string
            #elseif canImport(AppKit)
            return NSPasteboard.general.string(forType: .string)
            #else
            return nil
            #endif
        }()
        guard let text = rawClipboard?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
            linkFeedbackMessage = "Clipboard does not contain an invite link."
            return
        }
        let extracted = MyceliumStore.extractCanonicalMyceliumUri(from: text) ?? text
        pastedInviteLink = extracted
        handleScannedOrReceivedInvite(extracted)
    }

    private func handleScannedOrReceivedInvite(_ raw: String) {
        guard !isRedeemingScan else { return }
        linkFeedbackMessage = nil
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let canonical = MyceliumStore.extractCanonicalMyceliumUri(from: trimmed) ?? trimmed
        if canonical.hasPrefix("myc://airshare/v1/") {
            topTab = .airShare
            airShareReceiverUri = canonical
            return
        }
        isRedeemingScan = true
        Task {
            let connected = await store.connectWithFriendCode(canonical)
            isRedeemingScan = false
            if connected {
                #if canImport(UIKit) && !os(macOS)
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                #endif
                let resolvedName = store.lastFriendConnectedName ?? "your friend"
                let matchedFriend = store.lastConnectedFriendId.flatMap { store.friendProfile(for: $0) }
                    ?? store.friends.first(where: { $0.displayName.caseInsensitiveCompare(resolvedName) == .orderedSame })
                withAnimation(MyceliumTokens.bouncySpring(reduceMotion: reduceMotion)) {
                    connectedFriend = matchedFriend
                    connectedFriendName = matchedFriend?.displayName ?? resolvedName
                }
            } else {
                linkFeedbackMessage = store.lastPairError ?? "Could not connect right now. Please try again."
                pairScanRearmToken &+= 1
            }
        }
    }
}

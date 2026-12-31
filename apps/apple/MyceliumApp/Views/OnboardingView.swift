// SPDX-License-Identifier: AGPL-3.0-or-later
// OnboardingView — Account Creation, Zero-Friend Sign-In, & Screenshot-Protected Recovery Key Reveal

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct OnboardingView: View {
    @EnvironmentObject private var store: MyceliumStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var mode: OnboardingMode = .newAccount
    @State private var displayName = ""; @State private var handleInput = ""; @State private var bioInput = ""; @State private var reviewOptIn = true
    @State private var avatarPickerItem: PhotosPickerItem?
    @State private var avatarPhotoData: Data?
    private enum SubmissionState: Equatable {
        case idle
        case creating
        case signingIn
    }

    @State private var recoveryKeyInput = ""; @State private var deviceNameInput = ""; @State private var customRelayInput = ""; @State private var showCustomRelay = false; @State private var signInErrorText: String?; @State private var submissionState: SubmissionState = .idle
    @State private var hasClipboardStrings = false
    @State private var showBackupFileImporter = false
    @State private var pendingImportBackupFile: PendingBackupImportFile?
    @State private var step: OnboardingStep = .profile
    @State private var recoveryCode: String?; @State private var isCodeRevealed = false; @State private var screenshotWarningBanner: String?

    private enum OnboardingStep { case profile, optionalRecoveryKey }
    private enum OnboardingMode: String, CaseIterable, Identifiable {
        case newAccount = "New Account"
        case signIn = "Sign In"
        var id: String { rawValue }
    }

    private var palette: MyceliumPalette { MyceliumPalette(colorScheme: colorScheme) }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Spacer(minLength: 24)
                if step == .profile { welcomeAndAuthStep } else { optionalRecoveryKeyStep }
                Spacer(minLength: 32)
            }.padding(.horizontal, 24).frame(maxWidth: 480).frame(maxWidth: .infinity)
        }
        .background(palette.canvas.ignoresSafeArea())
        .onAppear {
            if deviceNameInput.isEmpty { deviceNameInput = MyceliumStore.defaultDeviceLabel }
            refreshClipboardAvailabilityFlag()
        }
        .onChange(of: avatarPickerItem) { item in
            guard let item else { return }
            Task {
                if let data = try? await item.loadTransferable(type: Data.self), !data.isEmpty {
                    if data.count > MyceliumMediaHelpers.maxRawMediaBytes {
                        signInErrorText = "Photo is too large (max 64 MB)."
                    } else {
                        avatarPhotoData = data
                    }
                }
            }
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
                    signInErrorText = "Couldn't read that backup file."
                }
            case .failure:
                break
            }
        }
        .sheet(item: $pendingImportBackupFile) { file in
            ImportAccountBackupSheet(file: file, customRelay: customRelayInput) {
                pendingImportBackupFile = nil
            }
            .environmentObject(store)
            .presentationDetents([.medium])
            .presentationDragIndicator(.visible)
        }
        #if canImport(UIKit) && !os(macOS)
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            if isCodeRevealed { isCodeRevealed = false; screenshotWarningBanner = "Recovery Key hidden after screenshot. Save it in your password manager or write it down instead." }
        }
        #endif
    }

    private var welcomeAndAuthStep: some View {
        VStack(alignment: .leading, spacing: 20) {
            MyceliumBrandMarkView(size: 56)
            Text("Welcome to Mycelium").font(.system(size: 28, weight: .bold)).foregroundStyle(palette.inkPrimary)
            Text("A calm place for your real friends, shared moments, and dinner plans.").font(.system(size: 16)).foregroundStyle(palette.inkSecondary)

            if let deferred = store.pendingDeferredInviteUri, !deferred.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(palette.repostEmerald)
                    Text("Friend invite ready — will connect automatically after setup.")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer(minLength: 4)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.addressUnlockedBg))
            } else if hasClipboardStrings {
                Button {
                    queueInviteFromClipboardOnUserTap()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "doc.on.clipboard")
                            .font(.system(size: 13.5, weight: .semibold))
                        Text("Connect from copied invite")
                            .font(.system(size: 13.5, weight: .semibold))
                    }
                    .foregroundStyle(palette.brandPrimary)
                    .padding(.horizontal, 14)
                    .frame(minHeight: 38)
                    .background(Capsule().fill(palette.brandTint))
                }
                .buttonStyle(.plain)
                .disabled(submissionState != .idle)
            }

            Picker("Account Mode", selection: $mode) {
                ForEach(OnboardingMode.allCases) { option in
                    Text(option.rawValue).tag(option)
                }
            }
            .pickerStyle(.segmented)
            .disabled(submissionState != .idle)
            .onChange(of: mode) { _ in signInErrorText = nil }

            if mode == .newAccount {
                newAccountForm
            } else {
                signInForm
            }
        }
    }

    private var newAccountForm: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 14) {
                PhotosPicker(selection: $avatarPickerItem, matching: .images) {
                    ZStack(alignment: .bottomTrailing) {
                        if let avatarPhotoData {
                            MyceliumCachedImage(data: avatarPhotoData) { img in
                                img.resizable()
                                    .scaledToFill()
                                    .frame(width: 72, height: 72)
                                    .clipShape(Circle())
                            } placeholder: {
                                Circle().fill(palette.subtle).frame(width: 72, height: 72)
                            }
                        } else {
                            MyceliumAvatarView(
                                name: displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "You" : displayName,
                                size: 72,
                                palette: palette
                            )
                        }
                        Circle()
                            .fill(palette.brandPrimary)
                            .frame(width: 24, height: 24)
                            .overlay(
                                Image(systemName: "camera.fill")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(Color.white)
                            )
                            .overlay(Circle().stroke(palette.canvas, lineWidth: 2))
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Choose profile photo")

                VStack(alignment: .leading, spacing: 4) {
                    PhotosPicker(selection: $avatarPickerItem, matching: .images) {
                        Text(avatarPhotoData == nil ? "Add profile photo" : "Change photo")
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(palette.brandPrimary)
                    }
                    .buttonStyle(.plain)
                    if avatarPhotoData != nil {
                        Button("Remove photo") {
                            avatarPhotoData = nil
                            avatarPickerItem = nil
                        }
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(palette.inkSecondary)
                        .buttonStyle(.plain)
                    } else {
                        Text("Optional · visible to your friends")
                            .font(.system(size: 12.5))
                            .foregroundStyle(palette.inkSecondary)
                    }
                }
                Spacer(minLength: 0)
            }

            VStack(alignment: .leading, spacing: 14) {
                inputField("What's your name?", placeholder: "Alex Rivera", text: $displayName)
                inputField("Handle (optional)", placeholder: "@maya", text: $handleInput)
                inputField("Short bio (optional)", placeholder: "Coffee, ceramics, weekend hikes", text: $bioInput)
            }

            advancedConnectionDisclosure

            VStack(alignment: .leading, spacing: 8) {
                Text("Community Review")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                Text("How it works: Reported disputes are reviewed independently by a randomly selected panel of peers with all names and handles removed, and outcomes require consensus.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.inkSecondary)
                Text("What may be presented: Anonymized message or post transcripts and surrounding context from user reports, which can include offensive, harassing, or mature text (illegal abuse media is never sent to reviewers).")
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.inkSecondary)
                Text("What is expected: Impartial, confidential, good-faith judgment based strictly on the facts presented. You can turn this off anytime in Settings.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(palette.inkSecondary)
                Toggle("Help review community reports", isOn: $reviewOptIn)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                    .tint(palette.brandPrimary)
                    .padding(.top, 4)
            }
            .padding(14)
            .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
            .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).stroke(palette.hairline, lineWidth: 1))
            if let err = signInErrorText {
                Text(err).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.likeRose)
            }
            let isCreatingProfile = (submissionState == .creating)
            let canContinue = !displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && submissionState == .idle
            Button {
                guard submissionState == .idle else { return }
                submissionState = .creating
                signInErrorText = nil
                let pickedAvatar = avatarPhotoData
                let relayOverride = customRelayInput.trimmingCharacters(in: .whitespacesAndNewlines)
                Task {
                    let ok = await store.completeOnboarding(displayName: displayName, handle: handleInput, bio: bioInput, reviewOptIn: reviewOptIn, markOnboarded: false)
                    if ok {
                        if !relayOverride.isEmpty {
                            await store.saveHomeRelay(relayOverride, silent: true)
                        }
                        if let pickedAvatar {
                            await store.updateProfileMedia(avatarData: pickedAvatar, bannerData: nil)
                        }
                        submissionState = .idle
                        step = .optionalRecoveryKey
                    } else {
                        submissionState = .idle
                        signInErrorText = store.lastRestoreError ?? "Couldn't create account. Check your handle and try again."
                    }
                }
            } label: {
                Group {
                    if isCreatingProfile {
                        ProgressView().tint(Color.white)
                    } else {
                        Text("Continue").font(.system(size: 16, weight: .bold)).foregroundStyle(Color.white)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 48)
                .background(Capsule().fill(canContinue ? palette.brandPrimary : palette.inkTertiary))
            }.buttonStyle(.plain).disabled(!canContinue)
        }
    }

    private var signInForm: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Enter your Recovery Key to sign in on this device. No friend invite link needed.")
                .font(.system(size: 14)).foregroundStyle(palette.inkSecondary)

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Recovery Key").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
                    Spacer()
                    Button {
                        pasteRecoveryKeyOnUserTap()
                    } label: {
                        Label("Paste", systemImage: "doc.on.clipboard")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(palette.brandPrimary)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 30)
                            .background(Capsule().fill(palette.brandTint))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Paste Recovery Key")
                }
                TextField("MYC-...", text: $recoveryKeyInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 15, design: .monospaced))
                    .autocorrectionDisabled(true)
                    #if os(iOS)
                    .textInputAutocapitalization(.characters)
                    #endif
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).stroke(palette.hairline, lineWidth: 1))
                    .foregroundStyle(palette.inkPrimary)
                    .onChange(of: recoveryKeyInput) { _ in signInErrorText = nil }
            }

            inputField("Device Name (optional)", placeholder: MyceliumStore.defaultDeviceLabel, text: $deviceNameInput)

            advancedConnectionDisclosure

            if let err = signInErrorText {
                Text(err).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.likeRose)
            }

            let isSigningIn = (submissionState == .signingIn)
            let canSignIn = !recoveryKeyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && submissionState == .idle
            Button {
                guard submissionState == .idle else { return }
                submissionState = .signingIn
                signInErrorText = nil
                Task {
                    let ok = await store.restoreProfileBackup(
                        recoveryCode: recoveryKeyInput,
                        deviceLabel: deviceNameInput,
                        customRelay: customRelayInput
                    )
                    submissionState = .idle
                    if !ok {
                        signInErrorText = store.lastRestoreError ?? "Check your Recovery Key and try again."
                    }
                }
            } label: {
                Group {
                    if isSigningIn {
                        ProgressView().tint(Color.white)
                    } else {
                        Text("Sign In").font(.system(size: 16, weight: .bold)).foregroundStyle(Color.white)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 48)
                .background(Capsule().fill(canSignIn ? palette.brandPrimary : palette.inkTertiary))
            }.buttonStyle(.plain).disabled(!canSignIn)

            HStack(spacing: 12) {
                Rectangle().fill(palette.hairline).frame(height: 1)
                Text("or").font(.system(size: 12.5, weight: .semibold)).foregroundStyle(palette.inkTertiary)
                Rectangle().fill(palette.hairline).frame(height: 1)
            }
            .padding(.vertical, 2)

            Button {
                guard submissionState == .idle else { return }
                signInErrorText = nil
                showBackupFileImporter = true
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "square.and.arrow.down.on.square")
                        .font(.system(size: 15, weight: .semibold))
                    Text("Import Backup File")
                        .font(.system(size: 15, weight: .semibold))
                }
                .foregroundStyle(palette.brandPrimary)
                .frame(maxWidth: .infinity, minHeight: 46)
                .background(Capsule().fill(palette.brandTint))
            }
            .buttonStyle(.plain)
            .disabled(submissionState != .idle)
        }
    }

    private var advancedConnectionDisclosure: some View {
        DisclosureGroup("Advanced connection", isExpanded: $showCustomRelay) {
            VStack(alignment: .leading, spacing: 6) {
                TextField("relay.example.com#code", text: $customRelayInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 14))
                    .autocorrectionDisabled(true)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
                    .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).stroke(palette.hairline, lineWidth: 1))
                    .foregroundStyle(palette.inkPrimary)
                    .onChange(of: customRelayInput) { _ in signInErrorText = nil }
                Text("Leave blank to use the standard relay.")
                    .font(.caption)
                    .foregroundStyle(palette.inkSecondary)
            }
            .padding(.top, 8)
        }
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(palette.inkSecondary)
    }

    private func refreshClipboardAvailabilityFlag() {
        #if canImport(UIKit) && !os(macOS)
        hasClipboardStrings = UIPasteboard.general.hasStrings
        #elseif canImport(AppKit)
        hasClipboardStrings = !(NSPasteboard.general.pasteboardItems?.isEmpty ?? true)
        #endif
    }

    private func pasteRecoveryKeyOnUserTap() {
        let raw: String? = {
            #if canImport(UIKit)
            return UIPasteboard.general.string
            #elseif canImport(AppKit)
            return NSPasteboard.general.string(forType: .string)
            #else
            return nil
            #endif
        }()
        if let text = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty {
            recoveryKeyInput = text
            signInErrorText = nil
        }
    }

    private func queueInviteFromClipboardOnUserTap() {
        let raw: String? = {
            #if canImport(UIKit)
            return UIPasteboard.general.string
            #elseif canImport(AppKit)
            return NSPasteboard.general.string(forType: .string)
            #else
            return nil
            #endif
        }()
        guard let text = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              let uri = MyceliumStore.extractCanonicalMyceliumUri(from: text),
              uri.hasPrefix("myc://pair/"),
              let url = URL(string: uri) else {
            signInErrorText = "Clipboard doesn't contain a Mycelium invite link."
            return
        }
        signInErrorText = nil
        Task { await store.handleIncomingUrl(url) }
    }

    private func inputField(_ title: String, placeholder: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.inkPrimary)
            TextField(placeholder, text: text).textFieldStyle(.plain).padding(14).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
                .overlay(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).stroke(palette.hairline, lineWidth: 1)).foregroundStyle(palette.inkPrimary)
        }
    }

    private var optionalRecoveryKeyStep: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("Save your Recovery Key").font(.system(size: 26, weight: .bold)).foregroundStyle(palette.inkPrimary)
            Text("Use your Recovery Key to sign in on another phone or computer, or to recover your account if you lose this device.").font(.system(size: 15)).foregroundStyle(palette.inkSecondary)
            if let warning = screenshotWarningBanner {
                Text(warning).font(.system(size: 13, weight: .medium)).foregroundStyle(palette.inkPrimary).padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.brandTint))
            }
            VStack(alignment: .leading, spacing: 12) {
                if isCodeRevealed, let code = recoveryCode {
                    ScreenshotProtectedCodeLabel(code: code, palette: palette).frame(minHeight: 72)
                    Button { isCodeRevealed = false } label: {
                        Label("Hide Recovery Key", systemImage: "eye.slash").font(.system(size: 14, weight: .semibold)).foregroundStyle(palette.brandPrimary).frame(minHeight: MyceliumTokens.minHitTarget)
                    }.buttonStyle(.plain)
                } else {
                    Button {
                        Task { if recoveryCode == nil { recoveryCode = await store.fetchRecoveryCodeAuthorized() }; if recoveryCode != nil { screenshotWarningBanner = nil; isCodeRevealed = true } }
                    } label: {
                        HStack(spacing: 10) { Image(systemName: "eye"); Text("Tap to reveal Recovery Key").font(.system(size: 15, weight: .semibold)) }
                            .foregroundStyle(palette.brandPrimary).frame(maxWidth: .infinity, minHeight: 56).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
                    }.buttonStyle(.plain)
                }
            }.padding(16).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusLg).stroke(palette.hairline, lineWidth: 1))

            Button { isCodeRevealed = false; store.finishOnboarding() } label: {
                Text("Go to Home").font(.system(size: 16, weight: .bold)).foregroundStyle(Color.white).frame(maxWidth: .infinity, minHeight: 48).background(Capsule().fill(palette.brandPrimary))
            }.buttonStyle(.plain)
            Button { isCodeRevealed = false; store.finishOnboarding() } label: {
                Text("I'll do this later in Settings").font(.system(size: 14, weight: .medium)).foregroundStyle(palette.inkSecondary).frame(maxWidth: .infinity, minHeight: MyceliumTokens.minHitTarget)
            }.buttonStyle(.plain)
        }
    }
}

public struct ScreenshotProtectedCodeLabel: View {
    let code: String, palette: MyceliumPalette
    public var body: some View {
        #if canImport(UIKit) && !os(macOS)
        SecureCanvasProtectedTextRepresentable(text: code, isDark: palette.isDark)
        #elseif canImport(AppKit)
        Text(code).font(.system(size: 15, weight: .semibold, design: .monospaced)).foregroundStyle(palette.inkPrimary)
            .padding(12).frame(maxWidth: .infinity, alignment: .leading).background(RoundedRectangle(cornerRadius: MyceliumTokens.radiusMd).fill(palette.subtle))
            .background(MacWindowScreenCaptureShield(protect: true))
        #endif
    }
}

#if canImport(UIKit) && !os(macOS)
private struct SecureCanvasProtectedTextRepresentable: UIViewRepresentable {
    let text: String, isDark: Bool
    func makeUIView(context: Context) -> UIView {
        let sf = UITextField(); sf.isSecureTextEntry = true; sf.isUserInteractionEnabled = false
        let label = UILabel(); label.numberOfLines = 0; label.font = UIFont.monospacedSystemFont(ofSize: 15, weight: .semibold); label.translatesAutoresizingMaskIntoConstraints = false
        let container = sf.subviews.first ?? UIView(); container.isUserInteractionEnabled = false; container.addSubview(label)
        NSLayoutConstraint.activate([label.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 8), label.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -8), label.topAnchor.constraint(equalTo: container.topAnchor, constant: 8), label.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -8)])
        context.coordinator.label = label; return container
    }
    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.label?.text = text
        context.coordinator.label?.textColor = isDark ? UIColor(red: 0.97, green: 0.98, blue: 0.98, alpha: 1) : UIColor(red: 0.06, green: 0.08, blue: 0.10, alpha: 1)
    }
    func makeCoordinator() -> Coordinator { Coordinator() }
    final class Coordinator { weak var label: UILabel? }
}
#elseif canImport(AppKit)
private struct MacWindowScreenCaptureShield: NSViewRepresentable {
    let protect: Bool
    func makeNSView(context: Context) -> ShieldNSView { let v = ShieldNSView(); v.protect = protect; return v }
    func updateNSView(_ nsView: ShieldNSView, context: Context) { nsView.protect = protect; nsView.applyPolicy() }
    final class ShieldNSView: NSView {
        var protect = true
        override func viewDidMoveToWindow() { super.viewDidMoveToWindow(); applyPolicy() }
        override func viewWillMove(toWindow newWindow: NSWindow?) { if newWindow == nil { window?.sharingType = .readOnly }; super.viewWillMove(toWindow: newWindow) }
        func applyPolicy() { window?.sharingType = protect ? .none : .readOnly }
    }
}
#endif

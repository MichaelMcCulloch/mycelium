// SPDX-License-Identifier: AGPL-3.0-or-later
// Polymorphic Apple Hardware Security Enclave (iOS 16+, iPadOS 16+, macOS 13+)
//
// Silently binds device identity to CryptoKit.SecureEnclave.P256 + DCAppAttestService
// with Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` storage (never iCloud-synced),
// falling back seamlessly on Simulator / VMs with zero scary alerts or crypto jargon.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

#if canImport(DeviceCheck)
import DeviceCheck
#endif
#if canImport(UIKit)
import UIKit
#endif

/// Explicit persisted lifecycle state for an Apple `DCAppAttestService` key so unattested keys
/// generated while offline are retried (or rotated on invalid key error) and never falsely
/// reported as `hasAppAttest = true`.
public enum AttestationKeyState: Equatable, Sendable {
    case none
    case pendingAttestation(keyId: String)
    case attested(keyId: String)
}

private struct PersistedAttestationRecord: Codable, Equatable, Sendable {
    let status: String // "pending" | "attested"
    let keyId: String
}

/// Snapshot of probed Apple OS & hardware capabilities passed into `mycelium_apple_init_node`.
public struct AppleHardwareCapabilities: Sendable, Equatable {
    public let platformCode: UInt32
    public let osMajor: UInt32
    public let isSimulator: Bool
    public let hasSecureEnclave: Bool
    public let hasAppAttest: Bool
    public let appAttestKeyId: String?
    public let deviceSigningPublicKeyRaw: Data

    /// Calm, human-friendly status string shown ONLY inside Settings -> Account Safety.
    public var calmAccountSafetyDescription: String {
        if !isSimulator && hasSecureEnclave {
            #if os(macOS)
            return "Protected by hardware on this Mac"
            #else
            if platformCode == 1 {
                return "Protected by hardware on this iPad"
            } else {
                return "Protected by hardware on this iPhone"
            }
            #endif
        } else {
            return "Standard device protection"
        }
    }
}

/// Manages non-exportable Secure Enclave P-256 keys, `DCAppAttestService` hardware attestation,
/// and `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` Keychain persistence.
public actor ApplePolymorphicEnclave {
    public static let shared = ApplePolymorphicEnclave()

    private let keychainService = "org.mycelium.app.device-enclave"
    private let seKeyAccount = "secure-enclave-p256-handle-v1"
    private let swKeyAccount = "software-keychain-p256-v1"
    private let legacyAppAttestKeyIdAccount = "dc-app-attest-key-id-v1"
    private let appAttestStateAccount = "dc-app-attest-state-v2"

    private var cachedCapabilities: AppleHardwareCapabilities?
    private var appAttestInFlight = false

    public init() {}

    /// Probe hardware capabilities and ensure a device-bound P-256 identity key exists (`< 50ms`).
    /// Never blocks startup on remote `DCAppAttestService.attestKey(...)` network round-trips;
    /// local Secure Enclave hardware posture is returned immediately while remote App Attest
    /// key attestation runs asynchronously in a detached background task.
    public func probeAndEnsureDeviceIdentity() async -> AppleHardwareCapabilities {
        if let existing = cachedCapabilities {
            if !existing.isSimulator && existing.hasSecureEnclave && !existing.hasAppAttest && !appAttestInFlight {
                appAttestInFlight = true
                let pubKey = existing.deviceSigningPublicKeyRaw
                Task.detached(priority: .utility) {
                    await ApplePolymorphicEnclave.shared.runBackgroundAppAttest(publicKeyData: pubKey)
                }
            }
            return existing
        }

        let osVersion = ProcessInfo.processInfo.operatingSystemVersion
        let osMajor = UInt32(max(0, osVersion.majorVersion))
        let platformCode = Self.detectPlatformCode()
        let isSim = Self.isRunningInSimulator()
        let seAvailable = !isSim && SecureEnclave.isAvailable

        let publicKeyData: Data
        if seAvailable, let sePub = loadOrCreateSecureEnclavePublicKey() {
            publicKeyData = sePub
        } else {
            publicKeyData = loadOrCreateSoftwareKeychainPublicKey()
        }

        let attestState = probeCachedAppAttestLocally(
            isSimulator: isSim,
            hasSecureEnclave: seAvailable
        )
        let appAttestReady: Bool
        let verifiedAttestKeyId: String?
        switch attestState {
        case .attested(let keyId):
            appAttestReady = true
            verifiedAttestKeyId = keyId
        case .none, .pendingAttestation:
            appAttestReady = false
            verifiedAttestKeyId = nil
        }

        let caps = AppleHardwareCapabilities(
            platformCode: platformCode,
            osMajor: osMajor,
            isSimulator: isSim,
            hasSecureEnclave: seAvailable,
            hasAppAttest: appAttestReady,
            appAttestKeyId: verifiedAttestKeyId,
            deviceSigningPublicKeyRaw: publicKeyData
        )
        self.cachedCapabilities = caps

        if !isSim && seAvailable && !appAttestReady && !appAttestInFlight {
            appAttestInFlight = true
            Task.detached(priority: .utility) {
                await ApplePolymorphicEnclave.shared.runBackgroundAppAttest(publicKeyData: publicKeyData)
            }
        }

        return caps
    }

    /// Sign an arbitrary domain-separated challenge using the hardware-bound Secure Enclave key
    /// (or ThisDeviceOnly Keychain fallback on Simulator).
    public func signDeviceAssertion(_ payload: Data) throws -> Data {
        if !Self.isRunningInSimulator(),
           SecureEnclave.isAvailable,
           let tokenData = readKeychainData(account: seKeyAccount) {
            let privateKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: tokenData)
            let sig = try privateKey.signature(for: payload)
            return sig.derRepresentation
        }

        if let rawKey = readKeychainData(account: swKeyAccount) {
            let privateKey = try P256.Signing.PrivateKey(rawRepresentation: rawKey)
            let sig = try privateKey.signature(for: payload)
            return sig.derRepresentation
        }

        let fresh = P256.Signing.PrivateKey()
        storeKeychainData(account: swKeyAccount, value: fresh.rawRepresentation)
        return try fresh.signature(for: payload).derRepresentation
    }

    /// Request Face ID / Touch ID / device passcode confirmation before revealing the user's
    /// Recovery Key in Settings.
    public nonisolated func confirmOwnerPresence(reason: String = "Confirm it's you to view your Recovery Key") async -> Bool {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            // If no passcode is configured on a test simulator, allow local access seamlessly.
            return Self.isRunningInSimulator()
        }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }

    // MARK: - Secure Enclave & Keychain (`WhenUnlockedThisDeviceOnly`)

    private func loadOrCreateSecureEnclavePublicKey() -> Data? {
        if let existingRep = readKeychainData(account: seKeyAccount),
           let existingKey = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: existingRep) {
            return existingKey.publicKey.x963Representation
        }

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &accessError
        ) else {
            return nil
        }

        guard let freshSeKey = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl) else {
            return nil
        }

        storeKeychainData(account: seKeyAccount, value: freshSeKey.dataRepresentation)
        return freshSeKey.publicKey.x963Representation
    }

    private func loadOrCreateSoftwareKeychainPublicKey() -> Data {
        if let raw = readKeychainData(account: swKeyAccount),
           let existing = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return existing.publicKey.x963Representation
        }
        let fresh = P256.Signing.PrivateKey()
        storeKeychainData(account: swKeyAccount, value: fresh.rawRepresentation)
        return fresh.publicKey.x963Representation
    }

    private func readPersistedAttestationState() -> AttestationKeyState {
        if let rawData = readKeychainData(account: appAttestStateAccount),
           let decoded = try? JSONDecoder().decode(PersistedAttestationRecord.self, from: rawData) {
            let cleanId = decoded.keyId.trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleanId.isEmpty {
                switch decoded.status {
                case "attested":
                    return .attested(keyId: cleanId)
                case "pending":
                    return .pendingAttestation(keyId: cleanId)
                default:
                    break
                }
            }
        }

        // Upgrade path from v1 schema where raw `keyId` was saved before `attestKey(...)` completed:
        // migrate to `.pendingAttestation` so `attestKey` is verified (or rotated if invalid).
        if let legacyData = readKeychainData(account: legacyAppAttestKeyIdAccount),
           let legacyId = String(data: legacyData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !legacyId.isEmpty {
            let migrated: AttestationKeyState = .pendingAttestation(keyId: legacyId)
            persistAttestationState(migrated)
            deleteKeychainData(account: legacyAppAttestKeyIdAccount)
            return migrated
        }

        return .none
    }

    private func persistAttestationState(_ state: AttestationKeyState) {
        switch state {
        case .none:
            deleteKeychainData(account: appAttestStateAccount)
        case .pendingAttestation(let keyId):
            let record = PersistedAttestationRecord(status: "pending", keyId: keyId)
            if let encoded = try? JSONEncoder().encode(record) {
                storeKeychainData(account: appAttestStateAccount, value: encoded)
            }
        case .attested(let keyId):
            let record = PersistedAttestationRecord(status: "attested", keyId: keyId)
            if let encoded = try? JSONEncoder().encode(record) {
                storeKeychainData(account: appAttestStateAccount, value: encoded)
            }
        }
    }

    private func probeCachedAppAttestLocally(
        isSimulator: Bool,
        hasSecureEnclave: Bool
    ) -> AttestationKeyState {
        guard !isSimulator, hasSecureEnclave else {
            return .none
        }
        #if canImport(DeviceCheck)
        if #available(iOS 16.0, macOS 13.0, *) {
            let service = DCAppAttestService.shared
            guard service.isSupported else {
                return .none
            }
            return readPersistedAttestationState()
        }
        #endif
        return .none
    }

    private func runBackgroundAppAttest(publicKeyData: Data) async {
        defer { appAttestInFlight = false }
        #if canImport(DeviceCheck)
        if #available(iOS 16.0, macOS 13.0, *) {
            let service = DCAppAttestService.shared
            guard service.isSupported else { return }

            let currentState = readPersistedAttestationState()
            if case .attested(let verifiedKeyId) = currentState {
                updateCachedAppAttest(keyId: verifiedKeyId)
                return
            }

            // Bind clientDataHash = SHA256("mycelium-v1-apple-app-attest" || se_pubkey)
            var contextBytes = Data("mycelium-v1-apple-app-attest".utf8)
            contextBytes.append(publicKeyData)
            let clientDataHash = Data(SHA256.hash(data: contextBytes))

            let candidateKeyId: String
            switch currentState {
            case .attested(let verifiedId):
                updateCachedAppAttest(keyId: verifiedId)
                return
            case .pendingAttestation(let pendingId):
                candidateKeyId = pendingId
            case .none:
                do {
                    let freshId = try await service.generateKey()
                    guard !freshId.isEmpty else { return }
                    persistAttestationState(.pendingAttestation(keyId: freshId))
                    candidateKeyId = freshId
                } catch {
                    return
                }
            }

            do {
                _ = try await service.attestKey(candidateKeyId, clientDataHash: clientDataHash)
                persistAttestationState(.attested(keyId: candidateKeyId))
                updateCachedAppAttest(keyId: candidateKeyId)
            } catch {
                // Rotate on invalid/already-consumed key errors; preserve `.pendingAttestation` on transient network errors.
                let shouldRotateKey: Bool = {
                    if let dcErr = error as? DCError {
                        return dcErr.code == .invalidKey || dcErr.code == .invalidInput
                    }
                    return false
                }()
                guard shouldRotateKey else {
                    return
                }
                persistAttestationState(.none)
                do {
                    let rotatedId = try await service.generateKey()
                    guard !rotatedId.isEmpty else { return }
                    persistAttestationState(.pendingAttestation(keyId: rotatedId))
                    _ = try await service.attestKey(rotatedId, clientDataHash: clientDataHash)
                    persistAttestationState(.attested(keyId: rotatedId))
                    updateCachedAppAttest(keyId: rotatedId)
                } catch {
                    // Hardware Secure Enclave remains active (`SecureEnclaveLocal`) when offline.
                }
            }
        }
        #endif
    }

    private func updateCachedAppAttest(keyId: String) {
        guard let existing = cachedCapabilities else { return }
        cachedCapabilities = AppleHardwareCapabilities(
            platformCode: existing.platformCode,
            osMajor: existing.osMajor,
            isSimulator: existing.isSimulator,
            hasSecureEnclave: existing.hasSecureEnclave,
            hasAppAttest: true,
            appAttestKeyId: keyId,
            deviceSigningPublicKeyRaw: existing.deviceSigningPublicKeyRaw
        )
    }

    private func readKeychainData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else { return nil }
        return item as? Data
    }

    private func deleteKeychainData(account: String) {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
        SecItemDelete(deleteQuery as CFDictionary)
    }

    private func storeKeychainData(account: String, value: Data) {
        deleteKeychainData(account: account)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecValueData as String: value,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false
        ]
        _ = SecItemAdd(addQuery as CFDictionary, nil)
    }

    private static func detectPlatformCode() -> UInt32 {
        #if os(macOS)
        return 2
        #elseif canImport(UIKit)
        return UIDevice.current.userInterfaceIdiom == .pad ? 1 : 0
        #else
        return 0
        #endif
    }

    private static func isRunningInSimulator() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }
}

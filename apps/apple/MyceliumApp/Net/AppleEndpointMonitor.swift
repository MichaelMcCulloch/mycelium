// SPDX-License-Identifier: AGPL-3.0-or-later
// AppleEndpointMonitor & AppleBleProximityMeshManager:
// 1. Network.NWPathMonitor + BSD getifaddrs LAN/direct IPv4 & IPv6 discovery
//    delegating VPN/loopback exclusion (`utun*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, `lo*`)
//    and quiescent fingerprint absorption (`fp_new == fp_old ==> 0 AppleNwGenPermit`)
//    to Rust's `VerifiedAppleBridgeMachine`.
// 2. MultipeerConnectivity routerless nearby bearer (`_mycelium-near._tcp`).
// 3. CoreBluetooth BLE + L2CAP CoC proximity mesh delegating GATT fragmentation,
//    reassembly, TTL eviction, radio generation/visibility quiescence, and per-peer
//    initiator tiebreak & backoff to Rust's verified `UnifiedClientPeripheralEngine`.

import Combine
import CoreBluetooth
import Darwin
import Foundation
import MultipeerConnectivity
import Network

public struct NearbyDiscoveredFriend: Identifiable, Equatable, Sendable {
    public var id: String { peerDisplayName }
    public var peerId: String { peerDisplayName }
    public let peerDisplayName: String
    public let peerRef: MCPeerID
}

@MainActor
public final class AppleEndpointMonitor: NSObject, ObservableObject {
    @Published public private(set) var routableEndpoints: [String] = []
    @Published public private(set) var hasLocalWifiOrWiredLink: Bool = false
    @Published public private(set) var nearbyFriends: [NearbyDiscoveredFriend] = []

    /// Invoked after a `150 ms` settle window whenever `NWPathMonitor` reports an interface update;
    /// Rust's `VerifiedAppleBridgeMachine::step_nw_path` absorbs unchanged fingerprints (`0` permits).
    public var onNetworkPathChanged: (([String]) -> Void)?

    private var pathMonitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "org.mycelium.apple.nwpath", qos: .utility)
    private var isMonitoring: Bool = false
    private var monitorGeneration: UInt64 = 0
    private var handoverDebounceTask: Task<Void, Never>?

    private let serviceType = "mycelium-near"
    private var isNearbyActive: Bool = false
    private var nearbyGeneration: UInt64 = 0
    private var localPeerId: MCPeerID?
    private var mcSession: MCSession?
    private var advertiser: MCNearbyServiceAdvertiser?
    private var browser: MCNearbyServiceBrowser?
    private var activeInviteUriProvider: (() -> String)?
    private var onReceivedFriendInviteUri: ((String) -> Void)?

    public override init() {
        super.init()
    }

    /// Start monitoring non-VPN physical/Wi-Fi/Ethernet interfaces via `NWPathMonitor`.
    public func startMonitoring() {
        handoverDebounceTask?.cancel()
        handoverDebounceTask = nil
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil

        monitorGeneration &+= 1
        if monitorGeneration == 0 {
            monitorGeneration = 1
        }
        let capturedGen = monitorGeneration
        isMonitoring = true

        let monitor = NWPathMonitor()
        self.pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            let eligibleInterfaces = path.availableInterfaces.filter { iface in
                MyceliumFFIBridge.isEligibleInterface(iface.name)
            }
            let hasWifiOrWired = eligibleInterfaces.contains {
                $0.type == .wifi || $0.type == .wiredEthernet
            }
            let discoveredAddrs = Self.enumerateNonVpnInterfaceAddresses()
            Task { @MainActor [weak self] in
                guard let self,
                      self.isMonitoring,
                      self.monitorGeneration == capturedGen else {
                    return
                }
                self.hasLocalWifiOrWiredLink = hasWifiOrWired
                self.routableEndpoints = discoveredAddrs

                self.handoverDebounceTask?.cancel()
                self.handoverDebounceTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: 150_000_000)
                    guard !Task.isCancelled,
                          let self,
                          self.isMonitoring,
                          self.monitorGeneration == capturedGen else {
                        return
                    }
                    self.onNetworkPathChanged?(self.routableEndpoints)
                }
            }
        }
        monitor.start(queue: monitorQueue)
    }

    public func stopMonitoring() {
        isMonitoring = false
        monitorGeneration &+= 1
        handoverDebounceTask?.cancel()
        handoverDebounceTask = nil
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        stopNearbyDiscovery()
    }

    // MARK: - Routerless Nearby Bearer (`MultipeerConnectivity`)

    public func startNearbyDiscovery(
        displayName: String,
        inviteUriProvider: @escaping () -> String,
        onInviteReceived: @escaping (String) -> Void
    ) {
        stopNearbyDiscovery()

        nearbyGeneration &+= 1
        if nearbyGeneration == 0 {
            nearbyGeneration = 1
        }
        isNearbyActive = true

        let cleanName = String(displayName.trimmingCharacters(in: .whitespacesAndNewlines).prefix(48))
        let peerLabel = cleanName.isEmpty ? "Mycelium Friend" : cleanName
        let peerId = MCPeerID(displayName: peerLabel)
        let session = MCSession(peer: peerId, securityIdentity: nil, encryptionPreference: .required)
        session.delegate = self

        let adv = MCNearbyServiceAdvertiser(peer: peerId, discoveryInfo: nil, serviceType: serviceType)
        adv.delegate = self

        let brw = MCNearbyServiceBrowser(peer: peerId, serviceType: serviceType)
        brw.delegate = self

        self.localPeerId = peerId
        self.mcSession = session
        self.advertiser = adv
        self.browser = brw
        self.activeInviteUriProvider = inviteUriProvider
        self.onReceivedFriendInviteUri = onInviteReceived

        adv.startAdvertisingPeer()
        brw.startBrowsingForPeers()
    }

    public func stopNearbyDiscovery() {
        isNearbyActive = false
        nearbyGeneration &+= 1
        advertiser?.delegate = nil
        advertiser?.stopAdvertisingPeer()
        browser?.delegate = nil
        browser?.stopBrowsingForPeers()
        mcSession?.delegate = nil
        mcSession?.disconnect()
        advertiser = nil
        browser = nil
        mcSession = nil
        localPeerId = nil
        activeInviteUriProvider = nil
        onReceivedFriendInviteUri = nil
        nearbyFriends.removeAll()
    }

    public func inviteNearbyFriend(_ nearby: NearbyDiscoveredFriend) {
        guard isNearbyActive, let browser, let session = mcSession else { return }
        let contextData = activeInviteUriProvider?().data(using: .utf8)
        browser.invitePeer(nearby.peerRef, to: session, withContext: contextData, timeout: 15)
    }

    // MARK: - POSIX `getifaddrs` Enumeration Skipping `utun*` VPN Interfaces

    nonisolated public static func enumerateNonVpnInterfaceAddresses() -> [String] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        var results: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            let iface = current.pointee
            cursor = iface.ifa_next

            let flags = Int32(iface.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            guard let namePtr = iface.ifa_name else { continue }
            let ifaceName = String(cString: namePtr)

            // Verified Rust prefix filter excludes `utun*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, `lo*`
            guard MyceliumFFIBridge.isEligibleInterface(ifaceName) else { continue }
            guard let sockAddr = iface.ifa_addr else { continue }

            let family = Int32(sockAddr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }

            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let sockLen: socklen_t = (family == AF_INET)
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)

            let rc = getnameinfo(
                sockAddr,
                sockLen,
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if rc == 0 {
                let ipStr = String(cString: hostBuffer)
                let cleanIp = ipStr.split(separator: "%").first.map(String.init) ?? ipStr
                if !cleanIp.hasPrefix("127.") && cleanIp != "::1" && !results.contains(cleanIp) {
                    results.append(cleanIp)
                }
            }
        }
        return results
    }
}

// MARK: - MultipeerConnectivity Delegates

extension AppleEndpointMonitor: MCSessionDelegate, MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate {
    nonisolated public func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        guard state == .connected else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isNearbyActive,
                  self.mcSession === session,
                  let uri = self.activeInviteUriProvider?(),
                  !uri.isEmpty,
                  let payload = uri.data(using: .utf8) else { return }
            try? session.send(payload, toPeers: [peerID], with: .reliable)
        }
    }

    nonisolated public func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        guard let text = String(data: data, encoding: .utf8),
              text.hasPrefix("myc://pair/") else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isNearbyActive,
                  self.mcSession === session else { return }
            self.onReceivedFriendInviteUri?(text)
        }
    }

    nonisolated public func session(
        _ session: MCSession,
        didReceive stream: InputStream,
        withName streamName: String,
        fromPeer peerID: MCPeerID
    ) {}

    nonisolated public func session(
        _ session: MCSession,
        didStartReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID,
        with progress: Progress
    ) {}

    nonisolated public func session(
        _ session: MCSession,
        didFinishReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID,
        at localURL: URL?,
        withError error: Error?
    ) {}

    nonisolated public func advertiser(
        _ advertiser: MCNearbyServiceAdvertiser,
        didReceiveInvitationFromPeer peerID: MCPeerID,
        withContext context: Data?,
        invitationHandler: @escaping (Bool, MCSession?) -> Void
    ) {
        Task { @MainActor [weak self] in
            guard let self,
                  self.isMonitoring,
                  self.isNearbyActive,
                  self.advertiser === advertiser,
                  let session = self.mcSession else {
                invitationHandler(false, nil)
                return
            }
            if let ctx = context,
               let uri = String(data: ctx, encoding: .utf8),
               uri.hasPrefix("myc://pair/") {
                self.onReceivedFriendInviteUri?(uri)
            }
            invitationHandler(true, session)
        }
    }

    nonisolated public func browser(
        _ browser: MCNearbyServiceBrowser,
        foundPeer peerID: MCPeerID,
        withDiscoveryInfo info: [String: String]?
    ) {
        Task { @MainActor [weak self] in
            guard let self,
                  self.isNearbyActive,
                  self.browser === browser else { return }
            let candidate = NearbyDiscoveredFriend(peerDisplayName: peerID.displayName, peerRef: peerID)
            if !self.nearbyFriends.contains(where: { $0.peerDisplayName == candidate.peerDisplayName }) {
                self.nearbyFriends.append(candidate)
            }
        }
    }

    nonisolated public func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        Task { @MainActor [weak self] in
            guard let self,
                  self.isNearbyActive,
                  self.browser === browser else { return }
            self.nearbyFriends.removeAll { $0.peerDisplayName == peerID.displayName }
        }
    }
}

// MARK: - Cross-Platform BLE + L2CAP CoC Proximity Mesh (`AppleBleProximityMeshManager`)

public enum BleRadioState: Equatable, Sendable {
    case stopped
    case waitingAdapterOn(generation: UInt64)
    case active(
        generation: UInt64,
        servicePublished: Bool,
        advertising: Bool,
        scanning: Bool,
        publishedPsm: CBL2CAPPSM?
    )
}

/// Thread-safe generation mirror synchronized from Rust's `VerifiedBleRadioMealy` and read inside
/// `nonisolated` CoreBluetooth and `StreamDelegate` callbacks before hopping to `@MainActor`.
private final class BleGenerationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var activeGen: UInt64 = 0 // 0 == stopped

    func setActive(_ generation: UInt64) {
        lock.lock()
        activeGen = generation
        lock.unlock()
    }

    func markStopped() {
        lock.lock()
        activeGen = 0
        lock.unlock()
    }

    func current() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return activeGen
    }
}

@MainActor
public final class AppleBleProximityMeshManager: NSObject, ObservableObject {
    public static let shared = AppleBleProximityMeshManager()

    // 100% wire-compatible UUIDs & framing with Android `BleProximityMeshManager.kt`
    public static let SERVICE_UUID = CBUUID(string: "f47ac10b-58cc-4372-a567-0e02b2c3d479")
    public static let INFO_CHAR_UUID = CBUUID(string: "f47ac10b-58cc-4372-a567-0e02b2c3d47a")
    public static let WIRE_CHAR_UUID = CBUUID(string: "f47ac10b-58cc-4372-a567-0e02b2c3d47b")

    public static let BLE_HEADER_BYTES = 12
    public static let DEFAULT_CHUNK_PAYLOAD_BYTES = 180
    public static let MAX_DATAGRAM_BYTES = 16_384
    public static let MAX_FRAGMENT_COUNT = 64

    private static let maxL2capTxBufferBytes = 256 * 1024
    private static let maxPendingFragmentsPerPeer = 256
    private static let maxEarlyInboundFramesPerPeer = 16

    @Published public private(set) var radioState: BleRadioState = .stopped
    @Published public private(set) var isRunning: Bool = false
    @Published public private(set) var connectedPeerCount: Int = 0
    @Published public private(set) var publishedL2capPsm: UInt16 = 0

    public var onPeerDiscovered: ((String) -> Void)?
    public var onInboundPacket: ((String, Data) -> Void)?
    public var onPeerDisconnected: ((String) -> Void)?
    public var onBearerReset: (() -> Void)?
    public var onConnectedPeersChanged: ((Int) -> Void)?

    private final class L2capSession {
        let peerUuid: UUID
        let channel: CBL2CAPChannel
        var rxBuffer = Data()
        var txBuffer = Data()

        init(peerUuid: UUID, channel: CBL2CAPChannel) {
            self.peerUuid = peerUuid
            self.channel = channel
        }
    }

    /// Per-UUID CoreBluetooth hardware transport handle; retry cooldowns, tiebreak grace, and
    /// GATT datagram reassembly live exclusively inside Rust's `UnifiedClientPeripheralEngine`.
    private struct PeerTransport {
        var peripheral: CBPeripheral? = nil
        var isConnectingPeripheral: Bool = false
        var clientWireChar: CBCharacteristic? = nil
        var isClientReady: Bool = false
        var subscribedCentral: CBCentral? = nil
        var l2capSession: L2capSession? = nil
        var isOpeningL2cap: Bool = false
        var bleLinkHex: String? = nil
        var earlyInboundFrames: [Data] = []
        var pendingClientFragments: [Data] = []
        var pendingServerFragments: [Data] = []

        var hasOpenTransport: Bool {
            l2capSession != nil || isClientReady || subscribedCentral != nil
        }

        var hasInboundTransport: Bool {
            l2capSession != nil || subscribedCentral != nil
        }
    }

    private nonisolated let generationGate = BleGenerationGate()

    private var localBleLinkIdHex: String = ""
    private var highPowerDiscovery: Bool = false
    private var isForegroundVisible: Bool = true
    private var activeScanAllowedByMealy: Bool = true
    private var impulseDecayTask: Task<Void, Never>?

    private var centralManager: CBCentralManager?
    private var peripheralManager: CBPeripheralManager?
    private var mutableInfoCharacteristic: CBMutableCharacteristic?
    private var mutableWireCharacteristic: CBMutableCharacteristic?
    private var l2capPublishPendingGen: UInt64?
    private var servicePublishPendingGen: UInt64?
    private var advertisingStartPendingGen: UInt64?

    private var peers: [UUID: PeerTransport] = [:]
    private var l2capSessionsByStreamId: [ObjectIdentifier: L2capSession] = [:]
    private var uuidsByBleLinkHex: [String: Set<UUID>] = [:]
    private var lastDiscoveryPokeMsByHex: [String: UInt64] = [:]

    public override init() {
        super.init()
    }

    private nonisolated static func nowEpochMs() -> UInt64 {
        UInt64(max(1, Int64(Date().timeIntervalSince1970 * 1000)))
    }

    private var currentGeneration: UInt64? {
        switch radioState {
        case .stopped:
            return nil
        case .waitingAdapterOn(let gen), .active(let gen, _, _, _, _):
            return gen
        }
    }

    private var isRadioActivePhase: Bool {
        if case .active = radioState {
            return true
        }
        return false
    }

    private func applyRadioState(_ next: BleRadioState) {
        radioState = next
        switch next {
        case .stopped:
            generationGate.markStopped()
            isRunning = false
            publishedL2capPsm = 0
        case .waitingAdapterOn(let gen):
            generationGate.setActive(gen)
            isRunning = true
            publishedL2capPsm = 0
        case .active(let gen, _, _, _, let psm):
            generationGate.setActive(gen)
            isRunning = true
            publishedL2capPsm = UInt16(psm ?? 0)
        }
    }

    @discardableResult
    private func syncRadioFromRustSnapshot(_ radioObj: [String: Any]) -> BleRadioState {
        let phase = (radioObj["phase"] as? NSNumber)?.intValue ?? 0
        let gen = MyceliumFFIBridge.jsonUInt64(radioObj, "generation") ?? 0
        activeScanAllowedByMealy = MyceliumFFIBridge.jsonBool(radioObj, "activeScanAllowed")
        let nextState: BleRadioState
        if phase == 2 && gen > 0 {
            let svc = MyceliumFFIBridge.jsonBool(radioObj, "servicePublished")
            let adv = MyceliumFFIBridge.jsonBool(radioObj, "advertising")
            let scan = MyceliumFFIBridge.jsonBool(radioObj, "scanning")
            let psmRaw = MyceliumFFIBridge.jsonUInt16(radioObj, "publishedPsm") ?? 0
            nextState = .active(
                generation: gen,
                servicePublished: svc,
                advertising: adv,
                scanning: scan,
                publishedPsm: psmRaw > 0 ? CBL2CAPPSM(psmRaw) : nil
            )
        } else if phase == 1 && gen > 0 {
            nextState = .waitingAdapterOn(generation: gen)
        } else {
            nextState = .stopped
        }
        applyRadioState(nextState)
        return nextState
    }

    private func mutateActiveRadioState(
        servicePublished: Bool? = nil,
        advertising: Bool? = nil,
        scanning: Bool? = nil,
        publishedPsm: CBL2CAPPSM?? = nil
    ) {
        guard case .active(let gen, let curSvc, let curAdv, let curScan, let curPsm) = radioState else {
            return
        }
        let nextPsm: CBL2CAPPSM? = {
            if let overridePsm = publishedPsm {
                return overridePsm
            }
            return curPsm
        }()
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_radio_update_subphases",
            payload: [
                "generation": NSNumber(value: gen),
                "servicePublished": servicePublished ?? curSvc,
                "advertising": advertising ?? curAdv,
                "scanning": scanning ?? curScan,
                "psm": NSNumber(value: UInt16(nextPsm ?? 0)),
            ]
        )
        if MyceliumFFIBridge.jsonBool(resp, "ok"),
           let radioObj = resp["radio"] as? [String: Any] {
            _ = syncRadioFromRustSnapshot(radioObj)
        }
    }

    @discardableResult
    public func start(localBleLinkIdHex: String, highPower: Bool = false) -> Bool {
        let cleanHex = localBleLinkIdHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Self.hexToBytes8(cleanHex) != nil else { return false }
        let linkIdChanged = (!self.localBleLinkIdHex.isEmpty && self.localBleLinkIdHex != cleanHex)
        self.localBleLinkIdHex = cleanHex
        self.highPowerDiscovery = highPower

        if isRunning && linkIdChanged {
            stop()
        }

        setForegroundVisibility(isForegroundVisible, triggerImpulse: highPower)

        if isRadioActivePhase && !linkIdChanged {
            reconfigureScanningIfPoweredOn()
            ensureAdvertisingAndServicePublished()
            return true
        }

        let adapterOn = (centralManager?.state == .poweredOn) || (peripheralManager?.state == .poweredOn)
        let startResp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_radio_request_start",
            payload: [
                "adapterOn": adapterOn,
                "nowMs": NSNumber(value: Self.nowEpochMs()),
            ]
        )
        guard MyceliumFFIBridge.jsonBool(startResp, "ok"),
              let radioObj = startResp["radio"] as? [String: Any] else {
            return false
        }
        l2capPublishPendingGen = nil
        servicePublishPendingGen = nil
        advertisingStartPendingGen = nil
        _ = syncRadioFromRustSnapshot(radioObj)

        if peripheralManager == nil {
            peripheralManager = CBPeripheralManager(delegate: self, queue: .main)
        } else if peripheralManager?.state == .poweredOn {
            promoteWaitingRadioIfPoweredOn()
            ensureAdvertisingAndServicePublished()
        }

        if centralManager == nil {
            centralManager = CBCentralManager(delegate: self, queue: .main)
        } else if centralManager?.state == .poweredOn {
            promoteWaitingRadioIfPoweredOn()
            reconfigureScanningIfPoweredOn()
        }
        return true
    }

    private func promoteWaitingRadioIfPoweredOn() {
        guard case .waitingAdapterOn(let waitingGen) = radioState else { return }
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_radio_adapter_on",
            payload: [
                "generation": NSNumber(value: waitingGen),
                "nowMs": NSNumber(value: Self.nowEpochMs()),
            ]
        )
        if MyceliumFFIBridge.jsonBool(resp, "ok"),
           let radioObj = resp["radio"] as? [String: Any] {
            _ = syncRadioFromRustSnapshot(radioObj)
        }
    }

    public func setForegroundVisibility(_ fgVisible: Bool, triggerImpulse: Bool = false) {
        isForegroundVisible = fgVisible
        impulseDecayTask?.cancel()
        impulseDecayTask = nil

        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_radio_set_visibility",
            payload: [
                "fgVisible": fgVisible,
                "triggerImpulse": triggerImpulse || highPowerDiscovery,
            ]
        )
        var remainingImpulseMs: UInt64 = 0
        if MyceliumFFIBridge.jsonBool(resp, "ok"),
           let radioObj = resp["radio"] as? [String: Any] {
            remainingImpulseMs = MyceliumFFIBridge.jsonUInt64(radioObj, "impulseRemainingMs") ?? 0
            if currentGeneration != nil {
                _ = syncRadioFromRustSnapshot(radioObj)
            } else {
                activeScanAllowedByMealy = MyceliumFFIBridge.jsonBool(radioObj, "activeScanAllowed")
            }
        }

        if isRadioActivePhase {
            reconfigureScanningIfPoweredOn()
        }

        if !fgVisible && remainingImpulseMs > 0 {
            impulseDecayTask = Task { @MainActor [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard !Task.isCancelled, let self, !self.isForegroundVisible else { break }
                    let tickResp = MyceliumFFIBridge.peripheralCommand(
                        op: "ble_radio_tick_impulse",
                        payload: ["elapsedMs": NSNumber(value: UInt64(1_000))]
                    )
                    guard MyceliumFFIBridge.jsonBool(tickResp, "ok"),
                          let radioObj = tickResp["radio"] as? [String: Any] else {
                        break
                    }
                    let rem = MyceliumFFIBridge.jsonUInt64(radioObj, "impulseRemainingMs") ?? 0
                    if self.currentGeneration != nil {
                        _ = self.syncRadioFromRustSnapshot(radioObj)
                    } else {
                        self.activeScanAllowedByMealy = MyceliumFFIBridge.jsonBool(radioObj, "activeScanAllowed")
                    }
                    if !self.activeScanAllowedByMealy {
                        self.centralManager?.stopScan()
                        break
                    }
                    if rem == 0 {
                        break
                    }
                }
            }
        }
    }

    public func setHighPowerDiscovery(_ active: Bool) {
        guard highPowerDiscovery != active else { return }
        highPowerDiscovery = active
        setForegroundVisibility(isForegroundVisible, triggerImpulse: active)
        guard isRadioActivePhase else { return }
        reconfigureScanningIfPoweredOn()
        ensureAdvertisingAndServicePublished()
    }

    public func stop() {
        impulseDecayTask?.cancel()
        impulseDecayTask = nil
        let hadActiveState = (currentGeneration != nil) || peers.values.contains(where: \.hasOpenTransport)
        generationGate.markStopped()
        _ = MyceliumFFIBridge.peripheralCommand(op: "ble_radio_stop")
        tearDownRadioHardwareAndPeers(nextRadioState: .stopped, notifyReset: hadActiveState)
    }

    public var hasConnectedPeers: Bool {
        connectedPeerCount > 0
    }

    // MARK: - Outbound Datagram Send (L2CAP CoC Fast-Path + Verified Rust GATT Fragmentation Fallback)

    public func sendDatagram(toPeerHex rawHex: String, datagram: Data) {
        guard isRadioActivePhase,
              !datagram.isEmpty,
              datagram.count <= Self.MAX_DATAGRAM_BYTES else {
            return
        }
        let peerHex = rawHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard peerHex.count == 16,
              peerHex != localBleLinkIdHex,
              let candidateUuids = uuidsByBleLinkHex[peerHex],
              !candidateUuids.isEmpty else {
            return
        }

        // 1. Prefer open L2CAP Connection-Oriented Channel (`[len_be16, payload]`).
        for uuid in candidateUuids {
            if let l2cap = peers[uuid]?.l2capSession, enqueueL2capFrame(datagram, on: l2cap) {
                return
            }
        }

        // 2. Fallback: 12-byte GATT fragmentation via Rust's `UnifiedClientPeripheralEngine`.
        for uuid in candidateUuids {
            guard var entry = peers[uuid],
                  let peripheral = entry.peripheral,
                  peripheral.state == .connected,
                  entry.clientWireChar != nil else {
                continue
            }
            let maxWrite = max(20, min(480, peripheral.maximumWriteValueLength(for: .withoutResponse) - 16))
            let fragments = fragmentGattDatagramViaRust(datagram: datagram, maxPayloadBytes: maxWrite)
            guard !fragments.isEmpty else { return }
            guard entry.pendingClientFragments.count + fragments.count <= Self.maxPendingFragmentsPerPeer else {
                continue
            }
            entry.pendingClientFragments.append(contentsOf: fragments)
            peers[uuid] = entry
            flushPendingClientFragments(for: uuid)
            return
        }

        for uuid in candidateUuids {
            guard var entry = peers[uuid],
                  let central = entry.subscribedCentral,
                  mutableWireCharacteristic != nil else {
                continue
            }
            let maxNotify = max(20, min(480, central.maximumUpdateValueLength - 16))
            let fragments = fragmentGattDatagramViaRust(datagram: datagram, maxPayloadBytes: maxNotify)
            guard !fragments.isEmpty else { return }
            guard entry.pendingServerFragments.count + fragments.count <= Self.maxPendingFragmentsPerPeer else {
                continue
            }
            entry.pendingServerFragments.append(contentsOf: fragments)
            peers[uuid] = entry
            flushPendingServerFragments()
            return
        }
    }

    private func fragmentGattDatagramViaRust(datagram: Data, maxPayloadBytes: Int) -> [Data] {
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_fragment_gatt",
            payload: [
                "dataBase64": datagram.base64EncodedString(),
                "senderBleLinkIdHex": localBleLinkIdHex,
                "maxPayloadBytes": NSNumber(value: max(20, maxPayloadBytes)),
            ]
        )
        guard MyceliumFFIBridge.jsonBool(resp, "ok"),
              let encodedFrames = resp["framesBase64"] as? [String] else {
            return []
        }
        var out: [Data] = []
        out.reserveCapacity(encodedFrames.count)
        for frameB64 in encodedFrames {
            guard let raw = Data(base64Encoded: frameB64) else { return [] }
            out.append(raw)
        }
        return out
    }

    // MARK: - Internal Radio & Session Lifecycle

    private func currentInfoPayload() -> Data {
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_encode_info",
            payload: [
                "bleLinkIdHex": localBleLinkIdHex,
                "psm": NSNumber(value: publishedL2capPsm),
            ]
        )
        if MyceliumFFIBridge.jsonBool(resp, "ok"),
           let b64 = resp["dataBase64"] as? String,
           let decoded = Data(base64Encoded: b64) {
            return decoded
        }
        return Data()
    }

    private func ensureAdvertisingAndServicePublished() {
        guard case .active(let gen, _, _, _, let psm) = radioState,
              let pm = peripheralManager,
              pm.state == .poweredOn else {
            return
        }
        if psm == nil && l2capPublishPendingGen != gen {
            l2capPublishPendingGen = gen
            pm.publishL2CAPChannel(withEncryption: false)
            return
        }
        publishGattServiceAndAdvertiseIfNeeded()
    }

    private func publishGattServiceAndAdvertiseIfNeeded() {
        guard case .active(let gen, let servicePublished, let advertising, _, _) = radioState,
              let pm = peripheralManager,
              pm.state == .poweredOn else {
            return
        }
        if !servicePublished {
            guard servicePublishPendingGen != gen else { return }
            let infoChar = CBMutableCharacteristic(
                type: Self.INFO_CHAR_UUID,
                properties: [.read],
                value: nil,
                permissions: [.readable]
            )
            let wireChar = CBMutableCharacteristic(
                type: Self.WIRE_CHAR_UUID,
                properties: [.writeWithoutResponse, .write, .notify],
                value: nil,
                permissions: [.writeable]
            )
            let service = CBMutableService(type: Self.SERVICE_UUID, primary: true)
            service.characteristics = [infoChar, wireChar]
            mutableInfoCharacteristic = infoChar
            mutableWireCharacteristic = wireChar
            servicePublishPendingGen = gen
            pm.removeAllServices()
            pm.add(service)
            return
        }
        if !advertising && !pm.isAdvertising && advertisingStartPendingGen != gen {
            advertisingStartPendingGen = gen
            pm.startAdvertising([
                CBAdvertisementDataServiceUUIDsKey: [Self.SERVICE_UUID],
            ])
        } else if pm.isAdvertising && !advertising {
            mutateActiveRadioState(advertising: true)
        }
    }

    private func reconfigureScanningIfPoweredOn() {
        guard case .active(_, _, _, let isScanning, _) = radioState,
              let cm = centralManager,
              cm.state == .poweredOn else {
            return
        }
        if isScanning {
            cm.stopScan()
        }
        // Law II Background Quiescence: never activate CoreBluetooth scan when Rust Mealy forbids it.
        guard activeScanAllowedByMealy else {
            mutateActiveRadioState(scanning: false)
            return
        }
        cm.scanForPeripherals(
            withServices: [Self.SERVICE_UUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: highPowerDiscovery]
        )
        mutateActiveRadioState(scanning: true)
    }

    private func handleAdapterPoweredOffOrReset() {
        let hadOpenPeers = peers.values.contains(where: \.hasOpenTransport)
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_radio_trip_dead",
            payload: [
                "nowMs": NSNumber(value: Self.nowEpochMs()),
                "autoRestart": true,
            ]
        )
        var nextState: BleRadioState = .stopped
        if MyceliumFFIBridge.jsonBool(resp, "ok"),
           let radioObj = resp["radio"] as? [String: Any] {
            nextState = syncRadioFromRustSnapshot(radioObj)
        }
        tearDownRadioHardwareAndPeers(nextRadioState: nextState, notifyReset: hadOpenPeers || isRunning)
    }

    private func tearDownRadioHardwareAndPeers(nextRadioState: BleRadioState, notifyReset: Bool) {
        let wasScanning: Bool
        let wasAdvertising: Bool
        let wasServicePublished: Bool
        let previousPsm: CBL2CAPPSM?

        switch radioState {
        case .stopped, .waitingAdapterOn:
            wasScanning = false
            wasAdvertising = false
            wasServicePublished = false
            previousPsm = nil
        case .active(_, let svc, let adv, let scan, let psm):
            wasScanning = scan
            wasAdvertising = adv
            wasServicePublished = svc
            previousPsm = psm
        }

        if let cm = centralManager {
            if wasScanning {
                cm.stopScan()
            }
            for entry in peers.values {
                if let peripheral = entry.peripheral,
                   (peripheral.state == .connected || peripheral.state == .connecting) {
                    cm.cancelPeripheralConnection(peripheral)
                }
            }
        }

        if let pm = peripheralManager {
            if pm.isAdvertising || wasAdvertising || advertisingStartPendingGen != nil {
                pm.stopAdvertising()
            }
            if let psm = previousPsm, psm != 0 {
                pm.unpublishL2CAPChannel(psm)
            }
            if wasServicePublished || servicePublishPendingGen != nil {
                pm.removeAllServices()
            }
        }

        l2capPublishPendingGen = nil
        servicePublishPendingGen = nil
        advertisingStartPendingGen = nil
        mutableInfoCharacteristic = nil
        mutableWireCharacteristic = nil

        for entry in peers.values {
            if let session = entry.l2capSession {
                closeL2capSessionStreams(session)
            }
        }
        peers.removeAll()
        l2capSessionsByStreamId.removeAll()
        uuidsByBleLinkHex.removeAll()
        lastDiscoveryPokeMsByHex.removeAll()

        applyRadioState(nextRadioState)
        refreshConnectedPeerCount()
        if notifyReset {
            onBearerReset?()
        }
    }

    private func refreshConnectedPeerCount() {
        var activeHexes = Set<String>()
        var openL2capCount = 0
        for entry in peers.values {
            if entry.l2capSession != nil {
                openL2capCount += 1
            }
            if let hex = entry.bleLinkHex,
               hex.count == 16,
               hex != localBleLinkIdHex,
               entry.hasOpenTransport {
                activeHexes.insert(hex)
            }
        }
        let count = max(activeHexes.count, openL2capCount)
        if connectedPeerCount != count {
            connectedPeerCount = count
            onConnectedPeersChanged?(count)
        }
    }

    private func registerPeerHex(_ rawHex: String, forPeerUuid uuid: UUID) {
        guard isRadioActivePhase else { return }
        let hex = rawHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard hex.count == 16, hex != localBleLinkIdHex, hex != "0000000000000000" else { return }

        var entry = peers[uuid] ?? PeerTransport()
        if let prevHex = entry.bleLinkHex, prevHex != hex {
            uuidsByBleLinkHex[prevHex]?.remove(uuid)
            let otherActiveForPrevHex = (uuidsByBleLinkHex[prevHex] ?? []).contains { otherUuid in
                otherUuid != uuid && (peers[otherUuid]?.hasOpenTransport == true)
            }
            if uuidsByBleLinkHex[prevHex]?.isEmpty == true {
                uuidsByBleLinkHex.removeValue(forKey: prevHex)
            }
            if !otherActiveForPrevHex {
                onPeerDisconnected?(prevHex)
            }
        }

        entry.bleLinkHex = hex
        let queuedFrames = entry.earlyInboundFrames
        entry.earlyInboundFrames.removeAll()
        peers[uuid] = entry

        _ = MyceliumFFIBridge.peripheralCommand(
            op: "ble_peer_discovered",
            payload: [
                "peerBleLinkIdHex": hex,
                "nowMs": NSNumber(value: Self.nowEpochMs()),
            ]
        )

        var set = uuidsByBleLinkHex[hex] ?? []
        set.insert(uuid)
        uuidsByBleLinkHex[hex] = set

        refreshConnectedPeerCount()
        pokeDiscoveryIfReady(for: uuid, peerHex: hex)

        if !queuedFrames.isEmpty {
            for frame in queuedFrames {
                onInboundPacket?(hex, frame)
            }
        }
    }

    private func pokeDiscoveryIfReady(for uuid: UUID, peerHex: String? = nil) {
        guard isRadioActivePhase, let entry = peers[uuid] else { return }
        let resolvedHex = peerHex ?? entry.bleLinkHex
        guard let hex = resolvedHex, hex.count == 16, hex != localBleLinkIdHex else { return }
        guard entry.hasOpenTransport else { return }
        let nowMs = Self.nowEpochMs()
        if let prevMs = lastDiscoveryPokeMsByHex[hex], nowMs >= prevMs, nowMs - prevMs < 4_000 {
            return
        }
        lastDiscoveryPokeMsByHex[hex] = nowMs
        onPeerDiscovered?(hex)
    }

    private func ensureReverseInfoLookup(for peerUuid: UUID) {
        guard isRadioActivePhase,
              peers[peerUuid]?.bleLinkHex == nil,
              let cm = centralManager,
              cm.state == .poweredOn else {
            return
        }
        var entry = peers[peerUuid] ?? PeerTransport()
        if let existing = entry.peripheral {
            if existing.state != .connected && existing.state != .connecting && !entry.isConnectingPeripheral {
                entry.isConnectingPeripheral = true
                peers[peerUuid] = entry
                existing.delegate = self
                cm.connect(existing, options: nil)
            }
            return
        }
        if let retrieved = cm.retrievePeripherals(withIdentifiers: [peerUuid]).first {
            entry.peripheral = retrieved
            retrieved.delegate = self
            if retrieved.state != .connected && retrieved.state != .connecting && !entry.isConnectingPeripheral {
                entry.isConnectingPeripheral = true
                peers[peerUuid] = entry
                cm.connect(retrieved, options: nil)
            } else {
                peers[peerUuid] = entry
            }
        }
    }

    private func recordPeerGattOutcome(uuid: UUID, bleLinkHex: String?, succeeded: Bool) {
        let trackHex = Self.peerTrackingHex(uuid: uuid, resolvedBleLinkHex: bleLinkHex)
        _ = MyceliumFFIBridge.peripheralCommand(
            op: "ble_peer_gatt_outcome",
            payload: [
                "peerBleLinkIdHex": trackHex,
                "succeeded": succeeded,
                "nowMs": NSNumber(value: Self.nowEpochMs()),
            ]
        )
    }

    private func evictPeerTransport(uuid: UUID, pauseRetries: Bool) {
        guard var entry = peers[uuid] else { return }
        let knownHex = entry.bleLinkHex
        entry.isConnectingPeripheral = false
        entry.isOpeningL2cap = false
        entry.clientWireChar = nil
        entry.isClientReady = false
        entry.pendingClientFragments.removeAll()
        entry.earlyInboundFrames.removeAll()
        if let l2cap = entry.l2capSession {
            entry.l2capSession = nil
            closeL2capSessionStreams(l2cap)
        }
        if pauseRetries {
            recordPeerGattOutcome(uuid: uuid, bleLinkHex: knownHex, succeeded: false)
        }
        peers[uuid] = entry
        maybeNotifyPeerFullyDisconnected(uuid: uuid)
        refreshConnectedPeerCount()
    }

    private func maybeNotifyPeerFullyDisconnected(uuid: UUID) {
        guard var entry = peers[uuid] else { return }
        guard !entry.hasOpenTransport else { return }
        let disconnectedHex = entry.bleLinkHex
        entry.bleLinkHex = nil
        peers[uuid] = entry

        guard let hex = disconnectedHex else { return }
        uuidsByBleLinkHex[hex]?.remove(uuid)
        let otherActiveForSameHex = (uuidsByBleLinkHex[hex] ?? []).contains { otherUuid in
            peers[otherUuid]?.hasOpenTransport == true
        }
        if uuidsByBleLinkHex[hex]?.isEmpty == true {
            uuidsByBleLinkHex.removeValue(forKey: hex)
        }
        if !otherActiveForSameHex {
            onPeerDisconnected?(hex)
        }
    }

    // MARK: - L2CAP CoC Stream Framing (`[len_be16, payload]`, `<= 16,384` B cross-OS mesh parity)

    private func attachL2capChannel(_ channel: CBL2CAPChannel) {
        guard isRadioActivePhase else {
            channel.inputStream?.close()
            channel.outputStream?.close()
            return
        }
        let peerUuid = channel.peer.identifier
        var entry = peers[peerUuid] ?? PeerTransport()
        entry.isOpeningL2cap = false
        if let old = entry.l2capSession {
            entry.l2capSession = nil
            closeL2capSessionStreams(old)
        }
        let session = L2capSession(peerUuid: peerUuid, channel: channel)
        entry.l2capSession = session
        let knownHex = entry.bleLinkHex
        peers[peerUuid] = entry
        recordPeerGattOutcome(uuid: peerUuid, bleLinkHex: knownHex, succeeded: true)

        if let input = channel.inputStream {
            l2capSessionsByStreamId[ObjectIdentifier(input)] = session
            input.delegate = self
            input.schedule(in: .main, forMode: .common)
            input.open()
        }
        if let output = channel.outputStream {
            l2capSessionsByStreamId[ObjectIdentifier(output)] = session
            output.delegate = self
            output.schedule(in: .main, forMode: .common)
            output.open()
        }
        refreshConnectedPeerCount()
        if let hex = knownHex {
            pokeDiscoveryIfReady(for: peerUuid, peerHex: hex)
        } else {
            ensureReverseInfoLookup(for: peerUuid)
        }
    }

    private func closeL2capSessionStreams(_ session: L2capSession) {
        if let input = session.channel.inputStream {
            l2capSessionsByStreamId.removeValue(forKey: ObjectIdentifier(input))
            input.delegate = nil
            input.remove(from: .main, forMode: .common)
            input.close()
        }
        if let output = session.channel.outputStream {
            l2capSessionsByStreamId.removeValue(forKey: ObjectIdentifier(output))
            output.delegate = nil
            output.remove(from: .main, forMode: .common)
            output.close()
        }
        session.rxBuffer.removeAll(keepingCapacity: false)
        session.txBuffer.removeAll(keepingCapacity: false)
    }

    private func enqueueL2capFrame(_ payload: Data, on session: L2capSession) -> Bool {
        guard !payload.isEmpty,
              payload.count <= Self.MAX_DATAGRAM_BYTES,
              payload.count <= Int(UInt16.max),
              session.txBuffer.count + 2 + payload.count <= Self.maxL2capTxBufferBytes else {
            return false
        }
        let len = payload.count
        session.txBuffer.append(UInt8((len >> 8) & 0xFF))
        session.txBuffer.append(UInt8(len & 0xFF))
        session.txBuffer.append(payload)
        flushL2capTx(session)
        return true
    }

    private func flushL2capTx(_ session: L2capSession) {
        guard let output = session.channel.outputStream else { return }
        while !session.txBuffer.isEmpty && output.hasSpaceAvailable {
            let written = session.txBuffer.withUnsafeBytes { rawBuf -> Int in
                guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return output.write(base, maxLength: rawBuf.count)
            }
            if written > 0 {
                session.txBuffer.removeFirst(written)
            } else if written < 0 {
                teardownSingleL2capSession(session)
                return
            } else {
                break
            }
        }
    }

    private func drainL2capRx(_ session: L2capSession) {
        guard let input = session.channel.inputStream else { return }
        var scratch = [UInt8](repeating: 0, count: 4096)
        while input.hasBytesAvailable {
            let count = input.read(&scratch, maxLength: scratch.count)
            if count > 0 {
                session.rxBuffer.append(scratch, count: count)
                if session.rxBuffer.count > Self.MAX_DATAGRAM_BYTES * 4 {
                    teardownSingleL2capSession(session)
                    return
                }
            } else if count < 0 {
                teardownSingleL2capSession(session)
                return
            } else {
                break
            }
        }

        while session.rxBuffer.count >= 2 {
            let b0 = Int(session.rxBuffer[session.rxBuffer.startIndex])
            let b1 = Int(session.rxBuffer[session.rxBuffer.index(after: session.rxBuffer.startIndex)])
            let frameLen = (b0 << 8) | b1
            guard frameLen > 0, frameLen <= Self.MAX_DATAGRAM_BYTES else {
                teardownSingleL2capSession(session)
                return
            }
            guard session.rxBuffer.count >= 2 + frameLen else {
                break
            }
            let payloadStart = session.rxBuffer.index(session.rxBuffer.startIndex, offsetBy: 2)
            let payloadEnd = session.rxBuffer.index(payloadStart, offsetBy: frameLen)
            let frame = Data(session.rxBuffer[payloadStart..<payloadEnd])
            session.rxBuffer.removeSubrange(session.rxBuffer.startIndex..<payloadEnd)
            deliverInboundL2capPayload(frame, fromPeerUuid: session.peerUuid)
        }
    }

    private func deliverInboundL2capPayload(_ payload: Data, fromPeerUuid peerUuid: UUID) {
        guard isRadioActivePhase else { return }
        if let hex = peers[peerUuid]?.bleLinkHex, hex.count == 16, hex != localBleLinkIdHex {
            onInboundPacket?(hex, payload)
        } else {
            var entry = peers[peerUuid] ?? PeerTransport()
            if entry.earlyInboundFrames.count < Self.maxEarlyInboundFramesPerPeer {
                entry.earlyInboundFrames.append(payload)
                peers[peerUuid] = entry
            }
            ensureReverseInfoLookup(for: peerUuid)
        }
    }

    private func teardownSingleL2capSession(_ session: L2capSession) {
        let uuid = session.peerUuid
        if var entry = peers[uuid], entry.l2capSession === session {
            entry.l2capSession = nil
            peers[uuid] = entry
        }
        closeL2capSessionStreams(session)
        maybeNotifyPeerFullyDisconnected(uuid: uuid)
        refreshConnectedPeerCount()
    }

    // MARK: - Fragmented GATT `WIRE_CHAR_UUID` Pump (Rust Reassembly & Eviction)

    private func flushPendingClientFragments(for uuid: UUID) {
        guard isRadioActivePhase,
              var entry = peers[uuid],
              let peripheral = entry.peripheral,
              peripheral.state == .connected,
              let wireChar = entry.clientWireChar,
              !entry.pendingClientFragments.isEmpty else {
            return
        }
        while !entry.pendingClientFragments.isEmpty {
            if !peripheral.canSendWriteWithoutResponse {
                break
            }
            let frag = entry.pendingClientFragments.removeFirst()
            peripheral.writeValue(frag, for: wireChar, type: .withoutResponse)
        }
        peers[uuid] = entry
    }

    private func flushPendingServerFragments() {
        guard case .active(let gen, _, _, _, _) = radioState,
              let pm = peripheralManager,
              pm.state == .poweredOn,
              let wireChar = mutableWireCharacteristic else {
            return
        }
        for uuid in Array(peers.keys) {
            guard var entry = peers[uuid], !entry.pendingServerFragments.isEmpty else {
                continue
            }
            guard let central = entry.subscribedCentral else {
                entry.pendingServerFragments.removeAll()
                peers[uuid] = entry
                continue
            }
            var stalled = false
            var deliveredAny = false
            while !entry.pendingServerFragments.isEmpty {
                let frag = entry.pendingServerFragments[0]
                if pm.updateValue(frag, for: wireChar, onSubscribedCentrals: [central]) {
                    entry.pendingServerFragments.removeFirst()
                    deliveredAny = true
                } else {
                    stalled = true
                    break
                }
            }
            peers[uuid] = entry
            if deliveredAny {
                _ = MyceliumFFIBridge.peripheralCommand(
                    op: "ble_radio_notify_outcome",
                    payload: [
                        "generation": NSNumber(value: gen),
                        "succeeded": true,
                        "nowMs": NSNumber(value: Self.nowEpochMs()),
                    ]
                )
            }
            if stalled { break }
        }
    }

    private func handleIncomingGattWireFrame(_ frame: Data, fromPeerUuid peerUuid: UUID) {
        guard isRadioActivePhase else { return }
        let nowMs = Self.nowEpochMs()
        _ = MyceliumFFIBridge.peripheralCommand(
            op: "ble_evict_expired",
            payload: ["nowMs": NSNumber(value: nowMs)]
        )
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_ingest_gatt_wire",
            payload: [
                "frameBase64": frame.base64EncodedString(),
                "nowMs": NSNumber(value: nowMs),
            ]
        )
        guard MyceliumFFIBridge.jsonBool(resp, "ok"),
              MyceliumFFIBridge.jsonBool(resp, "complete"),
              let senderRaw = resp["senderBleLinkIdHex"] as? String,
              let payloadB64 = resp["payloadBase64"] as? String,
              let reassembled = Data(base64Encoded: payloadB64) else {
            return
        }
        let senderHex = senderRaw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard senderHex.count == 16, senderHex != localBleLinkIdHex else { return }
        registerPeerHex(senderHex, forPeerUuid: peerUuid)
        if !reassembled.isEmpty {
            onInboundPacket?(senderHex, reassembled)
        }
    }

    private func handleInfoCharacteristicBytes(_ data: Data, fromPeerUuid peerUuid: UUID, peripheral: CBPeripheral) {
        guard isRadioActivePhase else { return }
        let resp = MyceliumFFIBridge.peripheralCommand(
            op: "ble_decode_info",
            payload: ["dataBase64": data.base64EncodedString()]
        )
        guard MyceliumFFIBridge.jsonBool(resp, "ok"),
              MyceliumFFIBridge.jsonBool(resp, "valid"),
              let rawHex = resp["bleLinkIdHex"] as? String else {
            return
        }
        let peerHex = rawHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard peerHex.count == 16,
              peerHex != "0000000000000000",
              peerHex != localBleLinkIdHex else {
            return
        }
        let psm = MyceliumFFIBridge.jsonUInt16(resp, "psm") ?? 0
        registerPeerHex(peerHex, forPeerUuid: peerUuid)
        var entry = peers[peerUuid] ?? PeerTransport()
        if psm > 0,
           entry.l2capSession == nil,
           !entry.isOpeningL2cap {
            entry.isOpeningL2cap = true
            peers[peerUuid] = entry
            peripheral.openL2CAPChannel(CBL2CAPPSM(psm))
        }
    }

    // MARK: - Hex & Peer Tracking Key Helpers

    private nonisolated static func peerTrackingHex(uuid: UUID, resolvedBleLinkHex: String?) -> String {
        if let hex = resolvedBleLinkHex?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           hex.count == 16,
           hex != "0000000000000000" {
            return hex
        }
        let u = uuid.uuid
        let raw = [
            u.0 ^ u.8,
            u.1 ^ u.9,
            u.2 ^ u.10,
            u.3 ^ u.11,
            u.4 ^ u.12,
            u.5 ^ u.13,
            u.6 ^ u.14,
            (u.7 ^ u.15) | 0x01,
        ]
        return bytesToHex(Data(raw))
    }

    public nonisolated static func hexToBytes8(_ hex: String) -> Data? {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count == 16 else { return nil }
        var out = Data(capacity: 8)
        var cursor = clean.startIndex
        for _ in 0..<8 {
            let next = clean.index(cursor, offsetBy: 2)
            guard let byte = UInt8(clean[cursor..<next], radix: 16) else { return nil }
            out.append(byte)
            cursor = next
        }
        return out
    }

    public nonisolated static func bytesToHex(_ data: Data) -> String {
        let lut: [Character] = Array("0123456789abcdef")
        var chars: [Character] = []
        chars.reserveCapacity(data.count * 2)
        for b in data {
            chars.append(lut[Int(b >> 4)])
            chars.append(lut[Int(b & 0x0F)])
        }
        return String(chars)
    }
}

// MARK: - CoreBluetooth & Stream Delegates (`AppleBleProximityMeshManager`)

extension AppleBleProximityMeshManager: CBCentralManagerDelegate, CBPeripheralManagerDelegate, CBPeripheralDelegate, StreamDelegate {
    nonisolated public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.centralManager === central else {
                return
            }
            if central.state == .poweredOn {
                self.promoteWaitingRadioIfPoweredOn()
                self.reconfigureScanningIfPoweredOn()
            } else {
                self.mutateActiveRadioState(scanning: false)
                if central.state == .poweredOff || central.state == .resetting || central.state == .unauthorized {
                    self.handleAdapterPoweredOffOrReset()
                }
            }
        }
    }

    nonisolated public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.centralManager === central else {
                return
            }
            let uuid = peripheral.identifier
            let nowMs = Self.nowEpochMs()
            var entry = self.peers[uuid] ?? PeerTransport()
            entry.peripheral = peripheral
            self.peers[uuid] = entry

            var scannedHex: String? = nil
            if let serviceData = advertisementData[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data],
               let idBytes = serviceData[Self.SERVICE_UUID],
               idBytes.count >= 8 {
                let hex = Self.bytesToHex(idBytes.prefix(8))
                if hex == self.localBleLinkIdHex { return }
                scannedHex = hex
                self.registerPeerHex(hex, forPeerUuid: uuid)
            }

            guard var refreshedEntry = self.peers[uuid] else { return }
            let knownHex = scannedHex ?? refreshedEntry.bleLinkHex
            if knownHex == self.localBleLinkIdHex { return }
            let trackHex = Self.peerTrackingHex(uuid: uuid, resolvedBleLinkHex: knownHex)
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "ble_peer_discovered",
                payload: [
                    "peerBleLinkIdHex": trackHex,
                    "nowMs": NSNumber(value: nowMs),
                ]
            )

            guard peripheral.state != .connected,
                  peripheral.state != .connecting,
                  !refreshedEntry.isConnectingPeripheral else {
                return
            }

            let effectiveLocalHex = (knownHex?.count == 16 && self.localBleLinkIdHex.count == 16)
                ? self.localBleLinkIdHex
                : "0000000000000000"
            let gateResp = MyceliumFFIBridge.peripheralCommand(
                op: "ble_peer_should_connect",
                payload: [
                    "localBleLinkIdHex": effectiveLocalHex,
                    "peerBleLinkIdHex": trackHex,
                    "hasInboundTransport": refreshedEntry.hasInboundTransport,
                    "nowMs": NSNumber(value: nowMs),
                ]
            )
            guard MyceliumFFIBridge.jsonBool(gateResp, "ok"),
                  MyceliumFFIBridge.jsonBool(gateResp, "allow") else {
                return
            }

            refreshedEntry.isConnectingPeripheral = true
            self.peers[uuid] = refreshedEntry
            peripheral.delegate = self
            central.connect(peripheral, options: nil)
        }
    }

    nonisolated public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.centralManager === central else {
                return
            }
            let uuid = peripheral.identifier
            var entry = self.peers[uuid] ?? PeerTransport()
            entry.isConnectingPeripheral = false
            entry.peripheral = peripheral
            self.peers[uuid] = entry
            peripheral.delegate = self
            peripheral.discoverServices([Self.SERVICE_UUID])
        }
    }

    nonisolated public func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.centralManager === central else {
                return
            }
            self.evictPeerTransport(uuid: peripheral.identifier, pauseRetries: true)
        }
    }

    nonisolated public func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.centralManager === central else {
                return
            }
            self.evictPeerTransport(uuid: peripheral.identifier, pauseRetries: error != nil)
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self, self.currentGeneration == capturedGen else { return }
            guard error == nil,
                  let services = peripheral.services,
                  let meshService = services.first(where: { $0.uuid == Self.SERVICE_UUID }) else {
                self.evictPeerTransport(uuid: peripheral.identifier, pauseRetries: true)
                return
            }
            let uuid = peripheral.identifier
            let entry = self.peers[uuid] ?? PeerTransport(peripheral: peripheral)
            self.peers[uuid] = entry
            self.recordPeerGattOutcome(uuid: uuid, bleLinkHex: entry.bleLinkHex, succeeded: true)
            peripheral.discoverCharacteristics([Self.INFO_CHAR_UUID, Self.WIRE_CHAR_UUID], for: meshService)
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self, self.currentGeneration == capturedGen else { return }
            guard error == nil, let chars = service.characteristics else {
                self.evictPeerTransport(uuid: peripheral.identifier, pauseRetries: true)
                return
            }
            let uuid = peripheral.identifier
            var entry = self.peers[uuid] ?? PeerTransport(peripheral: peripheral)
            for ch in chars {
                if ch.uuid == Self.WIRE_CHAR_UUID {
                    entry.clientWireChar = ch
                    peripheral.setNotifyValue(true, for: ch)
                } else if ch.uuid == Self.INFO_CHAR_UUID {
                    peripheral.readValue(for: ch)
                }
            }
            self.peers[uuid] = entry
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  characteristic.uuid == Self.WIRE_CHAR_UUID else {
                return
            }
            let uuid = peripheral.identifier
            var entry = self.peers[uuid] ?? PeerTransport(peripheral: peripheral)
            entry.isClientReady = true
            self.peers[uuid] = entry
            self.refreshConnectedPeerCount()
            self.pokeDiscoveryIfReady(for: uuid)
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0, error == nil, let value = characteristic.value else { return }
        let charUuid = characteristic.uuid
        let peerUuid = peripheral.identifier
        Task { @MainActor [weak self] in
            guard let self, self.currentGeneration == capturedGen else { return }
            if charUuid == Self.INFO_CHAR_UUID {
                self.handleInfoCharacteristicBytes(value, fromPeerUuid: peerUuid, peripheral: peripheral)
            } else if charUuid == Self.WIRE_CHAR_UUID {
                self.handleIncomingGattWireFrame(value, fromPeerUuid: peerUuid)
            }
        }
    }

    nonisolated public func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        let uuid = peripheral.identifier
        Task { @MainActor [weak self] in
            guard let self, self.currentGeneration == capturedGen else { return }
            self.flushPendingClientFragments(for: uuid)
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else {
            channel?.inputStream?.close()
            channel?.outputStream?.close()
            return
        }
        Task { @MainActor [weak self] in
            guard let self, self.currentGeneration == capturedGen else {
                channel?.inputStream?.close()
                channel?.outputStream?.close()
                return
            }
            let uuid = peripheral.identifier
            if var entry = self.peers[uuid] {
                entry.isOpeningL2cap = false
                self.peers[uuid] = entry
            }
            guard error == nil, let channel else { return }
            self.attachL2capChannel(channel)
        }
    }

    // MARK: - Peripheral Manager (GATT Server + L2CAP CoC Listener)

    nonisolated public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                return
            }
            if peripheral.state == .poweredOn {
                self.promoteWaitingRadioIfPoweredOn()
                self.ensureAdvertisingAndServicePublished()
            } else {
                self.l2capPublishPendingGen = nil
                self.servicePublishPendingGen = nil
                self.advertisingStartPendingGen = nil
                self.mutateActiveRadioState(
                    servicePublished: false,
                    advertising: false,
                    publishedPsm: .some(nil)
                )
                if peripheral.state == .poweredOff || peripheral.state == .resetting || peripheral.state == .unauthorized {
                    self.handleAdapterPoweredOffOrReset()
                }
            }
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didPublishL2CAPChannel PSM: CBL2CAPPSM, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else {
            if error == nil && PSM != 0 {
                peripheral.unpublishL2CAPChannel(PSM)
            }
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                if error == nil && PSM != 0 {
                    peripheral.unpublishL2CAPChannel(PSM)
                }
                return
            }
            self.l2capPublishPendingGen = nil
            let resolvedPsm: CBL2CAPPSM? = (error == nil && PSM != 0) ? PSM : nil
            self.mutateActiveRadioState(publishedPsm: .some(resolvedPsm))
            self.publishGattServiceAndAdvertiseIfNeeded()
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral,
                  service.uuid == Self.SERVICE_UUID else {
                return
            }
            self.servicePublishPendingGen = nil
            if error == nil {
                self.mutateActiveRadioState(servicePublished: true)
                self.publishGattServiceAndAdvertiseIfNeeded()
            } else {
                self.mutableInfoCharacteristic = nil
                self.mutableWireCharacteristic = nil
                self.mutateActiveRadioState(servicePublished: false)
            }
        }
    }

    nonisolated public func peripheralManagerDidStartAdvertising(_ peripheral: CBPeripheralManager, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else {
            if peripheral.isAdvertising {
                peripheral.stopAdvertising()
            }
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                if peripheral.isAdvertising {
                    peripheral.stopAdvertising()
                }
                return
            }
            self.advertisingStartPendingGen = nil
            self.mutateActiveRadioState(advertising: error == nil && peripheral.isAdvertising)
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didOpen channel: CBL2CAPChannel?, error: Error?) {
        let capturedGen = generationGate.current()
        guard error == nil, let channel else { return }
        guard capturedGen != 0 else {
            channel.inputStream?.close()
            channel.outputStream?.close()
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                channel.inputStream?.close()
                channel.outputStream?.close()
                return
            }
            self.attachL2capChannel(channel)
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
        let capturedGen = generationGate.current()
        Task { @MainActor [weak self] in
            guard capturedGen != 0,
                  let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                peripheral.respond(to: request, withResult: .unlikelyError)
                return
            }
            if request.characteristic.uuid == Self.INFO_CHAR_UUID {
                let info = self.currentInfoPayload()
                if request.offset > info.count {
                    peripheral.respond(to: request, withResult: .invalidOffset)
                } else {
                    request.value = request.offset == info.count ? Data() : info.subdata(in: request.offset..<info.count)
                    peripheral.respond(to: request, withResult: .success)
                }
                self.ensureReverseInfoLookup(for: request.central.identifier)
            } else {
                peripheral.respond(to: request, withResult: .requestNotSupported)
            }
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        let capturedGen = generationGate.current()
        Task { @MainActor [weak self] in
            guard capturedGen != 0,
                  let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                if let first = requests.first {
                    peripheral.respond(to: first, withResult: .unlikelyError)
                }
                return
            }
            for req in requests where req.characteristic.uuid == Self.WIRE_CHAR_UUID {
                if let val = req.value {
                    self.handleIncomingGattWireFrame(val, fromPeerUuid: req.central.identifier)
                }
            }
            if let first = requests.first {
                peripheral.respond(to: first, withResult: .success)
            }
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didSubscribeTo characteristic: CBCharacteristic) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0, characteristic.uuid == Self.WIRE_CHAR_UUID else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                return
            }
            let uuid = central.identifier
            var entry = self.peers[uuid] ?? PeerTransport()
            entry.subscribedCentral = central
            self.peers[uuid] = entry
            self.recordPeerGattOutcome(uuid: uuid, bleLinkHex: entry.bleLinkHex, succeeded: true)
            self.refreshConnectedPeerCount()
            self.pokeDiscoveryIfReady(for: uuid)
            self.ensureReverseInfoLookup(for: uuid)
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, central: CBCentral, didUnsubscribeFrom characteristic: CBCharacteristic) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0, characteristic.uuid == Self.WIRE_CHAR_UUID else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                return
            }
            let uuid = central.identifier
            if var entry = self.peers[uuid] {
                entry.subscribedCentral = nil
                entry.pendingServerFragments.removeAll()
                self.peers[uuid] = entry
            }
            self.maybeNotifyPeerFullyDisconnected(uuid: uuid)
            self.refreshConnectedPeerCount()
        }
    }

    nonisolated public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  self.peripheralManager === peripheral else {
                return
            }
            self.flushPendingServerFragments()
        }
    }

    // MARK: - StreamDelegate (L2CAP CoC Input/Output Streams)

    nonisolated public func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        let streamId = ObjectIdentifier(aStream)
        Task { @MainActor [weak self] in
            guard let self,
                  self.currentGeneration == capturedGen,
                  let session = self.l2capSessionsByStreamId[streamId] else {
                return
            }
            switch eventCode {
            case .hasBytesAvailable:
                self.drainL2capRx(session)
            case .hasSpaceAvailable:
                self.flushL2capTx(session)
            case .endEncountered, .errorOccurred:
                self.teardownSingleL2capSession(session)
            default:
                break
            }
        }
    }
}

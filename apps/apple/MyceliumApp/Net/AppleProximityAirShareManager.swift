// SPDX-License-Identifier: AGPL-3.0-or-later
// AppleProximityAirShareManager — Native Proximity Transport & Share Sheet Helpers for AirShare
// 1. CoreBluetooth BLE 5 L2CAP Connection-Oriented Channels (`publishL2CAPChannel` / `openL2CAPChannel`)
// 2. Network.framework AWDL (`NWParameters.includePeerToPeer = true`, `_mycairshare._tcp`) & MultipeerConnectivity
// 3. NEHotspotConfigurationManager (`joinOnce = true`) for ephemeral cross-platform hotspot join & auto-disconnect
// 4. UIActivityViewController Share Sheet helper for clean system export/share

import Combine
import CoreBluetooth
import Foundation
import MultipeerConnectivity
import Network
import SwiftUI
#if os(iOS)
import NetworkExtension
import UIKit
#elseif os(macOS)
import AppKit
#endif

public struct DiscoveredAirSharePeer: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let transportKind: String // "awdl" | "ble" | "multipeer"
    public let blePsm: UInt16?
}

/// Thread-safe generation gate for `AppleProximityAirShareManager` so callbacks arriving after
/// `stopProximity()` abort immediately without resurrecting radios, channels, or peer lists.
private final class AirShareGenerationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var counter: UInt64 = 0
    private var activeGen: UInt64 = 0 // 0 == stopped

    func ensureActiveOrNext() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        if activeGen != 0 {
            return activeGen
        }
        counter &+= 1
        if counter == 0 {
            counter = 1
        }
        activeGen = counter
        return activeGen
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

/// Monotonic non-zero peer key allocator binding each `L2capChannelOwner` to a dedicated
/// `<= 64 KiB` `L2capLengthPrefixedFramer` slot inside Rust's `UnifiedClientPeripheralEngine`.
private enum L2capPeerKeyAllocator {
    private static let lock = NSLock()
    private static var nextId: UInt64 = 1

    static func allocate() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let assigned = nextId
        nextId &+= 1
        if nextId == 0 {
            nextId = 1
        }
        return assigned
    }
}

/// Owns a `CBL2CAPChannel` and BOTH its `inputStream` and `outputStream` scheduled on
/// `RunLoop.main` in `.common` mode, delegating 4-byte length-prefixed stream framing to Rust's
/// verified `UnifiedClientPeripheralEngine` (`l2cap_encode_frame` / `l2cap_push_bytes` /
/// `l2cap_remove_peer`, hard `<= 64 KiB` frame ceiling with immediate poison-on-oversize).
private final class L2capChannelOwner: NSObject, StreamDelegate, @unchecked Sendable {
    static let maxControlFrameBytes = 65_536

    let id = UUID()
    let peerKey: UInt64
    let channel: CBL2CAPChannel
    private let lock = NSLock()
    private var txData: Data
    private var txOffset: Int = 0
    private var hasEncodeError = false
    private var isClosed = false
    private let onFramesDecoded: @Sendable ([String]) -> Void
    private let onOwnerClosed: @Sendable (UUID) -> Void

    init(
        channel: CBL2CAPChannel,
        outgoingPayload: Data?,
        onFramesDecoded: @escaping @Sendable ([String]) -> Void,
        onOwnerClosed: @escaping @Sendable (UUID) -> Void
    ) {
        let allocatedKey = L2capPeerKeyAllocator.allocate()
        self.peerKey = allocatedKey
        self.channel = channel
        if let outgoingPayload {
            let encResp = MyceliumFFIBridge.peripheralCommand(
                op: "l2cap_encode_frame",
                payload: ["dataBase64": outgoingPayload.base64EncodedString()]
            )
            if MyceliumFFIBridge.jsonBool(encResp, "ok"),
               let b64 = encResp["frameBase64"] as? String,
               let framed = Data(base64Encoded: b64) {
                self.txData = framed
            } else {
                self.txData = Data()
                self.hasEncodeError = true
            }
        } else {
            self.txData = Data()
        }
        self.onFramesDecoded = onFramesDecoded
        self.onOwnerClosed = onOwnerClosed
        super.init()
    }

    @MainActor
    func open() {
        lock.lock()
        let alreadyClosed = isClosed
        let encodeFailed = hasEncodeError
        lock.unlock()
        guard !alreadyClosed else { return }
        if encodeFailed {
            close()
            return
        }

        if let input = channel.inputStream {
            input.delegate = self
            input.schedule(in: .main, forMode: .common)
            input.open()
        }
        if let output = channel.outputStream {
            output.delegate = self
            output.schedule(in: .main, forMode: .common)
            output.open()
            pumpOutput(output)
        }
    }

    func close() {
        lock.lock()
        if isClosed {
            lock.unlock()
            return
        }
        isClosed = true
        txData.removeAll(keepingCapacity: false)
        txOffset = 0
        lock.unlock()

        _ = MyceliumFFIBridge.peripheralCommand(
            op: "l2cap_remove_peer",
            payload: ["peerKey": NSNumber(value: peerKey)]
        )

        let tearDownStreams: @Sendable () -> Void = { [channel] in
            if let input = channel.inputStream {
                input.delegate = nil
                input.remove(from: .main, forMode: .common)
                input.close()
            }
            if let output = channel.outputStream {
                output.delegate = nil
                output.remove(from: .main, forMode: .common)
                output.close()
            }
        }
        if Thread.isMainThread {
            tearDownStreams()
        } else {
            DispatchQueue.main.async(execute: tearDownStreams)
        }
        onOwnerClosed(id)
    }

    private func pumpOutput(_ out: OutputStream) {
        while out.hasSpaceAvailable {
            lock.lock()
            if isClosed {
                lock.unlock()
                return
            }
            let remaining = txData.count - txOffset
            if remaining <= 0 {
                if !txData.isEmpty {
                    txData.removeAll(keepingCapacity: false)
                    txOffset = 0
                }
                lock.unlock()
                return
            }
            let slice = txData.subdata(in: txOffset..<txData.count)
            lock.unlock()

            let written = slice.withUnsafeBytes { buf -> Int in
                guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return out.write(base, maxLength: slice.count)
            }
            if written < 0 {
                close()
                return
            }
            if written == 0 {
                return
            }

            lock.lock()
            if !isClosed {
                txOffset += written
                if txOffset >= txData.count {
                    txData.removeAll(keepingCapacity: false)
                    txOffset = 0
                }
            }
            lock.unlock()
        }
    }

    private func drainInput(_ input: InputStream) {
        var scratch = [UInt8](repeating: 0, count: 16 * 1024)
        var decodedFrames: [String] = []
        var protocolError = false

        while input.hasBytesAvailable {
            lock.lock()
            let closedNow = isClosed
            lock.unlock()
            if closedNow { return }

            let got = input.read(&scratch, maxLength: scratch.count)
            if got < 0 {
                protocolError = true
                break
            }
            if got == 0 {
                break
            }

            lock.lock()
            if isClosed {
                lock.unlock()
                return
            }
            let chunk = Data(bytes: scratch, count: got)
            let pushResp = MyceliumFFIBridge.peripheralCommand(
                op: "l2cap_push_bytes",
                payload: [
                    "peerKey": NSNumber(value: peerKey),
                    "chunkBase64": chunk.base64EncodedString(),
                ]
            )
            if !MyceliumFFIBridge.jsonBool(pushResp, "ok") {
                protocolError = true
            } else if let framesB64 = pushResp["framesBase64"] as? [String] {
                for frameB64 in framesB64 {
                    if let payloadData = Data(base64Encoded: frameB64),
                       let text = String(data: payloadData, encoding: .utf8),
                       !text.isEmpty {
                        decodedFrames.append(text)
                    }
                }
            }
            lock.unlock()

            if protocolError {
                break
            }
        }

        if !decodedFrames.isEmpty {
            onFramesDecoded(decodedFrames)
        }
        if protocolError {
            close()
        }
    }

    public func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        lock.lock()
        let closedNow = isClosed
        lock.unlock()
        guard !closedNow else { return }

        switch eventCode {
        case .hasBytesAvailable:
            if let input = aStream as? InputStream {
                drainInput(input)
            }
        case .hasSpaceAvailable:
            if let out = aStream as? OutputStream {
                pumpOutput(out)
            }
        case .endEncountered, .errorOccurred:
            close()
        default:
            break
        }
    }
}

@MainActor
public final class AppleProximityAirShareManager: NSObject, ObservableObject {
    public static let shared = AppleProximityAirShareManager()

    public static let bleServiceUUID = CBUUID(string: "7F9B2E10-6C4A-4D8E-9A11-6D7963656C01")
    public static let blePsmCharacteristicUUID = CBUUID(string: "7F9B2E10-6C4A-4D8E-9A11-6D7963656C02")
    public static let awdlServiceType = "_mycairshare._tcp"
    public static let mcServiceType = "mycairshare"

    @Published public private(set) var centralPowerState: CBManagerState = .unknown
    @Published public private(set) var peripheralPowerState: CBManagerState = .unknown
    public var isBlePoweredOn: Bool {
        centralPowerState == .poweredOn || peripheralPowerState == .poweredOn
    }

    @Published public private(set) var isReceiveActive: Bool = false
    @Published public private(set) var isSendScanActive: Bool = false
    public var isRunning: Bool {
        isReceiveActive || isSendScanActive
    }

    @Published public private(set) var publishedBlePsm: UInt16?
    @Published public private(set) var awdlListeningPort: UInt16?
    @Published public private(set) var discoveredPeers: [DiscoveredAirSharePeer] = []
    @Published public private(set) var activeHotspotSsid: String?
    @Published public private(set) var statusNote: String = ""

    private nonisolated let generationGate = AirShareGenerationGate()
    private let ioQueue = DispatchQueue(label: "org.mycelium.apple.airshare.io", qos: .userInitiated)
    private var centralManager: CBCentralManager?
    private var peripheralManager: CBPeripheralManager?
    private var blePsmChar: CBMutableCharacteristic?
    private var isPublishingBleL2cap = false
    private var pendingBleL2capPhyGen: UInt64 = 0
    private var isBleCentralScanning = false
    private var discoveredPeripherals: [UUID: CBPeripheral] = [:]
    private var activeL2capChannels: [UUID: L2capChannelOwner] = [:]
    private var pendingOutgoingPayloads: [UUID: Data] = [:]

    private var awdlListener: NWListener?
    private var awdlBrowser: NWBrowser?
    private var activeAwdlConnections: [UUID: NWConnection] = [:]
    private var discoveredEndpoints: [String: NWEndpoint] = [:]

    private var mcPeerId: MCPeerID?
    private var mcSession: MCSession?
    private var mcAdvertiser: MCNearbyServiceAdvertiser?
    private var mcBrowser: MCNearbyServiceBrowser?
    private var mcPeers: [String: MCPeerID] = [:]

    private var onEnvelopeReceived: ((String) -> Void)?
    private var activeWindowSasLabel: String = ""

    public override init() {
        super.init()
    }

    private var activeGeneration: UInt64 {
        generationGate.current()
    }

    // MARK: - Lifecycle & Local Bearer Hints

    public func startProximityReceive(sasLabel: String, onEnvelopeReceived: @escaping (String) -> Void) {
        let gen = generationGate.ensureActiveOrNext()
        self.isReceiveActive = true
        self.onEnvelopeReceived = onEnvelopeReceived
        self.activeWindowSasLabel = sasLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        startAwdlListener(sasLabel: self.activeWindowSasLabel, generation: gen)
        startBlePeripheralIfAuthorized()
        startMultipeerSession(displayName: self.activeWindowSasLabel.isEmpty ? "Nearby Receiver" : "AirShare \(self.activeWindowSasLabel)")
    }

    public func startProximitySendScan(onEnvelopeReceived: ((String) -> Void)? = nil) {
        let gen = generationGate.ensureActiveOrNext()
        self.isSendScanActive = true
        if let onEnvelopeReceived { self.onEnvelopeReceived = onEnvelopeReceived }
        startAwdlBrowser(generation: gen)
        startBleCentralIfAuthorized()
        if mcSession == nil {
            startMultipeerSession(displayName: "Nearby Sender")
        }
    }

    public func stopProximity() {
        generationGate.markStopped()
        _ = MyceliumFFIBridge.peripheralCommand(op: "airshare_phy_stop_l2cap")
        isReceiveActive = false
        isSendScanActive = false
        isPublishingBleL2cap = false
        pendingBleL2capPhyGen = 0
        activeWindowSasLabel = ""
        onEnvelopeReceived = nil

        awdlListener?.stateUpdateHandler = nil
        awdlListener?.newConnectionHandler = nil
        awdlListener?.cancel()
        awdlListener = nil
        awdlListeningPort = nil

        awdlBrowser?.browseResultsChangedHandler = nil
        awdlBrowser?.cancel()
        awdlBrowser = nil
        for conn in activeAwdlConnections.values {
            conn.cancel()
        }
        activeAwdlConnections.removeAll()
        discoveredEndpoints.removeAll()

        if let pm = peripheralManager {
            if pm.isAdvertising {
                pm.stopAdvertising()
            }
            if let psm = publishedBlePsm {
                pm.unpublishL2CAPChannel(psm)
            }
            pm.removeAllServices()
        }
        publishedBlePsm = nil
        blePsmChar = nil

        if let cm = centralManager {
            if isBleCentralScanning {
                cm.stopScan()
            }
            for peripheral in discoveredPeripherals.values where peripheral.state == .connected || peripheral.state == .connecting {
                cm.cancelPeripheralConnection(peripheral)
            }
        }
        isBleCentralScanning = false
        discoveredPeripherals.removeAll()
        pendingOutgoingPayloads.removeAll()

        let owners = Array(activeL2capChannels.values)
        activeL2capChannels.removeAll()
        for owner in owners {
            owner.close()
        }

        mcAdvertiser?.delegate = nil
        mcAdvertiser?.stopAdvertisingPeer()
        mcBrowser?.delegate = nil
        mcBrowser?.stopBrowsingForPeers()
        mcSession?.delegate = nil
        mcSession?.disconnect()
        mcAdvertiser = nil
        mcBrowser = nil
        mcSession = nil
        mcPeerId = nil
        mcPeers.removeAll()

        discoveredPeers.removeAll()
        statusNote = ""
    }

    /// Build ordered local proximity bearer hints (`lan_udp` -> `multipeer_awdl` -> `ble_l2cap`)
    /// matching Rust's canonical AirShare bearer ladder.
    public func localBearerHints(udpListenAddr: String = "") -> [MyceliumAirShareBearerHint] {
        var hints: [MyceliumAirShareBearerHint] = []
        let cleanUdp = udpListenAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanUdp.isEmpty {
            hints.append(MyceliumAirShareBearerHint(kind: "lan_udp", addr: cleanUdp))
        } else if let firstIp = AppleEndpointMonitor.enumerateNonVpnInterfaceAddresses().first {
            let port = awdlListeningPort ?? 42000
            let formatted = firstIp.contains(":") ? "[\(firstIp)]:\(port)" : "\(firstIp):\(port)"
            hints.append(MyceliumAirShareBearerHint(kind: "lan_udp", addr: formatted))
        }
        if let port = awdlListeningPort {
            let token = activeWindowSasLabel.isEmpty ? "awdl:\(port)" : "\(activeWindowSasLabel)@\(port)"
            hints.append(MyceliumAirShareBearerHint(kind: "multipeer_awdl", peerToken: token))
        } else if let peer = mcPeerId {
            hints.append(MyceliumAirShareBearerHint(kind: "multipeer_awdl", peerToken: peer.displayName))
        }
        if let psm = publishedBlePsm {
            hints.append(MyceliumAirShareBearerHint(kind: "ble_l2cap", psm: Int(psm), bleId: UInt64(psm)))
        }
        return hints
    }

    // MARK: - AWDL P2P Wi-Fi (`Network.framework` `includePeerToPeer = true`)

    private func makePeerToPeerTcpParams() -> NWParameters {
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        return params
    }

    private func startAwdlListener(sasLabel: String, generation: UInt64) {
        awdlListener?.stateUpdateHandler = nil
        awdlListener?.newConnectionHandler = nil
        awdlListener?.cancel()
        awdlListener = nil
        awdlListeningPort = nil
        do {
            let params = makePeerToPeerTcpParams()
            let listener = try NWListener(using: params)
            let serviceName = sasLabel.isEmpty ? "AirShare" : "AirShare-\(sasLabel)"
            listener.service = NWListener.Service(name: serviceName, type: Self.awdlServiceType, domain: nil)
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                Task { @MainActor [weak self, weak listener] in
                    guard let self,
                          let listener,
                          self.isReceiveActive,
                          self.activeGeneration == generation,
                          self.awdlListener === listener else {
                        return
                    }
                    if case .ready = state {
                        self.awdlListeningPort = listener.port?.rawValue
                    }
                }
            }
            listener.newConnectionHandler = { [weak self, weak listener] conn in
                guard let self, self.generationGate.current() == generation else {
                    conn.cancel()
                    return
                }
                Task { @MainActor [weak self, weak listener] in
                    guard let self,
                          let listener,
                          self.isReceiveActive,
                          self.activeGeneration == generation,
                          self.awdlListener === listener else {
                        conn.cancel()
                        return
                    }
                    let connId = UUID()
                    self.activeAwdlConnections[connId] = conn
                    self.acceptAwdlConnection(conn, connId: connId, generation: generation)
                }
            }
            listener.start(queue: ioQueue)
            self.awdlListener = listener
        } catch {
            statusNote = "Local Wi-Fi listener unavailable."
        }
    }

    private func startAwdlBrowser(generation: UInt64) {
        awdlBrowser?.browseResultsChangedHandler = nil
        awdlBrowser?.cancel()
        awdlBrowser = nil
        let params = makePeerToPeerTcpParams()
        let browser = NWBrowser(for: .bonjour(type: Self.awdlServiceType, domain: nil), using: params)
        browser.browseResultsChangedHandler = { [weak self, weak browser] results, _ in
            Task { @MainActor [weak self, weak browser] in
                guard let self,
                      let browser,
                      self.isSendScanActive,
                      self.activeGeneration == generation,
                      self.awdlBrowser === browser else {
                    return
                }
                self.discoveredEndpoints.removeAll()
                self.discoveredPeers.removeAll { $0.transportKind == "awdl" }
                for result in results {
                    let key = result.endpoint.debugDescription
                    let label: String
                    if case let .service(name, _, _, _) = result.endpoint {
                        label = name
                    } else {
                        label = "Nearby device"
                    }
                    self.discoveredEndpoints[key] = result.endpoint
                    let peer = DiscoveredAirSharePeer(id: "awdl:\(key)", label: label, transportKind: "awdl", blePsm: nil)
                    if !self.discoveredPeers.contains(where: { $0.id == peer.id }) {
                        self.discoveredPeers.append(peer)
                    }
                }
            }
        }
        browser.start(queue: ioQueue)
        self.awdlBrowser = browser
    }

    nonisolated private func acceptAwdlConnection(_ connection: NWConnection, connId: UUID, generation: UInt64) {
        connection.start(queue: ioQueue)
        readLengthPrefixedFrame(from: connection, connId: connId, generation: generation)
    }

    nonisolated private func finishAwdlConnection(_ connection: NWConnection, connId: UUID) {
        connection.cancel()
        Task { @MainActor [weak self] in
            self?.activeAwdlConnections.removeValue(forKey: connId)
        }
    }

    nonisolated private func readLengthPrefixedFrame(from connection: NWConnection, connId: UUID, generation: UInt64) {
        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { [weak self] headerData, _, _, error in
            guard let self,
                  self.generationGate.current() == generation,
                  error == nil,
                  let headerData,
                  headerData.count == 4 else {
                self?.finishAwdlConnection(connection, connId: connId) ?? connection.cancel()
                return
            }
            let rawLen = headerData.withUnsafeBytes { ptr -> UInt32 in
                ptr.load(as: UInt32.self).bigEndian
            }
            let frameLen = Int(rawLen)
            guard frameLen > 0, frameLen <= L2capChannelOwner.maxControlFrameBytes else {
                self.finishAwdlConnection(connection, connId: connId)
                return
            }
            connection.receive(minimumIncompleteLength: frameLen, maximumLength: frameLen) { [weak self] payloadData, _, _, err in
                if let self,
                   self.generationGate.current() == generation,
                   err == nil,
                   let payloadData,
                   let text = String(data: payloadData, encoding: .utf8),
                   !text.isEmpty {
                    Task { @MainActor [weak self] in
                        guard let self, self.isReceiveActive, self.activeGeneration == generation else { return }
                        self.onEnvelopeReceived?(text)
                    }
                }
                self?.finishAwdlConnection(connection, connId: connId) ?? connection.cancel()
            }
        }
    }

    public func sendEnvelopeViaAwdl(peerId: String, envelopeBase64: String) {
        guard isRunning else { return }
        let rawKey = peerId.hasPrefix("awdl:") ? String(peerId.dropFirst(5)) : peerId
        guard let endpoint = discoveredEndpoints[rawKey] else { return }
        let conn = NWConnection(to: endpoint, using: makePeerToPeerTcpParams())
        let connId = UUID()
        activeAwdlConnections[connId] = conn
        sendLengthPrefixed(text: envelopeBase64, over: conn, connId: connId)
    }

    private func sendLengthPrefixed(text: String, over connection: NWConnection, connId: UUID) {
        let body = Data(text.utf8)
        let encResp = MyceliumFFIBridge.peripheralCommand(
            op: "l2cap_encode_frame",
            payload: ["dataBase64": body.base64EncodedString()]
        )
        guard MyceliumFFIBridge.jsonBool(encResp, "ok"),
              let frameB64 = encResp["frameBase64"] as? String,
              let frame = Data(base64Encoded: frameB64) else {
            finishAwdlConnection(connection, connId: connId)
            return
        }
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                connection.send(content: frame, completion: .contentProcessed { [weak self] _ in
                    self?.finishAwdlConnection(connection, connId: connId) ?? connection.cancel()
                })
            case .failed, .cancelled:
                self?.finishAwdlConnection(connection, connId: connId) ?? connection.cancel()
            default:
                break
            }
        }
        connection.start(queue: ioQueue)
    }

    // MARK: - MultipeerConnectivity Helper (`mycairshare`)

    private func startMultipeerSession(displayName: String) {
        mcAdvertiser?.delegate = nil
        mcAdvertiser?.stopAdvertisingPeer()
        mcBrowser?.delegate = nil
        mcBrowser?.stopBrowsingForPeers()
        mcSession?.delegate = nil
        mcSession?.disconnect()
        mcPeers.removeAll()
        discoveredPeers.removeAll { $0.transportKind == "multipeer" }

        let clean = String(displayName.trimmingCharacters(in: .whitespacesAndNewlines).prefix(48))
        let peerId = MCPeerID(displayName: clean.isEmpty ? "Nearby Device" : clean)
        let session = MCSession(peer: peerId, securityIdentity: nil, encryptionPreference: .required)
        session.delegate = self

        let adv = MCNearbyServiceAdvertiser(peer: peerId, discoveryInfo: nil, serviceType: Self.mcServiceType)
        adv.delegate = self

        let brw = MCNearbyServiceBrowser(peer: peerId, serviceType: Self.mcServiceType)
        brw.delegate = self

        self.mcPeerId = peerId
        self.mcSession = session
        self.mcAdvertiser = adv
        self.mcBrowser = brw

        adv.startAdvertisingPeer()
        brw.startBrowsingForPeers()
    }

    public func sendEnvelopeViaMultipeer(peer: DiscoveredAirSharePeer, envelopeBase64: String) {
        guard isRunning, let session = mcSession, let mcPeer = mcPeers[peer.id] else { return }
        if !session.connectedPeers.contains(mcPeer), let browser = mcBrowser {
            browser.invitePeer(mcPeer, to: session, withContext: Data(envelopeBase64.utf8), timeout: 15)
            return
        }
        try? session.send(Data(envelopeBase64.utf8), toPeers: [mcPeer], with: .reliable)
    }

    // MARK: - CoreBluetooth BLE 5 L2CAP CoC Helper

    private func startBlePeripheralIfAuthorized() {
        if peripheralManager == nil {
            peripheralManager = CBPeripheralManager(delegate: self, queue: .main)
        } else if let pm = peripheralManager {
            peripheralPowerState = pm.state
            if pm.state == .poweredOn {
                publishBleL2capService()
            }
        }
    }

    private func startBleCentralIfAuthorized() {
        if centralManager == nil {
            centralManager = CBCentralManager(delegate: self, queue: .main)
        } else if let cm = centralManager {
            centralPowerState = cm.state
            if cm.state == .poweredOn {
                startCentralScanIfNeeded()
            }
        }
    }

    private func startCentralScanIfNeeded() {
        guard isSendScanActive, let cm = centralManager, cm.state == .poweredOn else { return }
        if isBleCentralScanning {
            cm.stopScan()
        }
        cm.scanForPeripherals(
            withServices: [Self.bleServiceUUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: false]
        )
        isBleCentralScanning = true
    }

    private func publishBleL2capService() {
        guard isReceiveActive,
              let pm = peripheralManager,
              pm.state == .poweredOn else {
            return
        }
        if publishedBlePsm == nil && !isPublishingBleL2cap {
            let beginResp = MyceliumFFIBridge.peripheralCommand(op: "airshare_phy_begin_l2cap")
            guard MyceliumFFIBridge.jsonBool(beginResp, "ok"),
                  let phyGen = MyceliumFFIBridge.jsonUInt64(beginResp, "generation"),
                  phyGen > 0 else {
                return
            }
            isPublishingBleL2cap = true
            pendingBleL2capPhyGen = phyGen
            pm.publishL2CAPChannel(withEncryption: true)
        }
    }

    public func sendEnvelopeViaBleL2cap(peripheralIdentifier: UUID, envelopeBase64: String) {
        guard isSendScanActive,
              let peripheral = discoveredPeripherals[peripheralIdentifier],
              let central = centralManager,
              central.state == .poweredOn else {
            return
        }
        pendingOutgoingPayloads[peripheralIdentifier] = Data(envelopeBase64.utf8)
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
    }

    // MARK: - Ephemeral Hotspot Join & Auto-Disconnect (`NEHotspotConfigurationManager`)

    public func joinEphemeralHotspot(ssid: String, passphrase: String) async -> Bool {
        let cleanSsid = ssid.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPass = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanSsid.isEmpty, !cleanPass.isEmpty else { return false }
        #if os(iOS)
        let beginResp = MyceliumFFIBridge.peripheralCommand(op: "airshare_phy_begin_hotspot")
        guard MyceliumFFIBridge.jsonBool(beginResp, "ok"),
              let phyGen = MyceliumFFIBridge.jsonUInt64(beginResp, "generation"),
              phyGen > 0 else {
            return false
        }
        let config = NEHotspotConfiguration(ssid: cleanSsid, passphrase: cleanPass, isWEP: false)
        config.joinOnce = true
        return await withCheckedContinuation { continuation in
            NEHotspotConfigurationManager.shared.apply(config) { [weak self] error in
                Task { @MainActor [weak self] in
                    if let error {
                        _ = MyceliumFFIBridge.peripheralCommand(
                            op: "airshare_phy_fail_or_stop_hotspot",
                            payload: ["generation": NSNumber(value: phyGen)]
                        )
                        self?.statusNote = "Couldn't join temporary Wi-Fi: \(error.localizedDescription)"
                        continuation.resume(returning: false)
                    } else {
                        let commitResp = MyceliumFFIBridge.peripheralCommand(
                            op: "airshare_phy_commit_hotspot",
                            payload: ["generation": NSNumber(value: phyGen)]
                        )
                        guard MyceliumFFIBridge.jsonBool(commitResp, "accepted") else {
                            NEHotspotConfigurationManager.shared.removeConfiguration(forSSID: cleanSsid)
                            continuation.resume(returning: false)
                            return
                        }
                        self?.activeHotspotSsid = cleanSsid
                        self?.statusNote = "Connected to temporary Wi-Fi"
                        continuation.resume(returning: true)
                    }
                }
            }
        }
        #else
        statusNote = "Join Wi-Fi network \"\(cleanSsid)\" to complete transfer."
        return false
        #endif
    }

    public func disconnectEphemeralHotspotIfNeeded() {
        _ = MyceliumFFIBridge.peripheralCommand(op: "airshare_phy_stop_hotspot")
        guard let ssid = activeHotspotSsid, !ssid.isEmpty else { return }
        #if os(iOS)
        NEHotspotConfigurationManager.shared.removeConfiguration(forSSID: ssid)
        #endif
        activeHotspotSsid = nil
        statusNote = ""
    }

    public func handleTransfersUpdated(_ transfers: [MyceliumAirShareTransferProgress]) {
        guard activeHotspotSsid != nil else { return }
        let anyActive = transfers.contains { !$0.completed }
        if !anyActive {
            disconnectEphemeralHotspotIfNeeded()
        }
    }
}

// MARK: - CoreBluetooth Delegates

extension AppleProximityAirShareManager: CBPeripheralManagerDelegate, CBCentralManagerDelegate, CBPeripheralDelegate {
    nonisolated public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        let capturedGen = generationGate.current()
        Task { @MainActor [weak self] in
            guard let self, self.peripheralManager === peripheral else { return }
            self.peripheralPowerState = peripheral.state
            if peripheral.state != .poweredOn {
                if self.pendingBleL2capPhyGen != 0 {
                    _ = MyceliumFFIBridge.peripheralCommand(
                        op: "airshare_phy_l2cap_exited",
                        payload: ["generation": NSNumber(value: self.pendingBleL2capPhyGen)]
                    )
                    self.pendingBleL2capPhyGen = 0
                }
                self.isPublishingBleL2cap = false
                self.publishedBlePsm = nil
            }
            guard capturedGen != 0,
                  self.activeGeneration == capturedGen,
                  self.isReceiveActive else {
                return
            }
            if peripheral.state == .poweredOn {
                self.publishBleL2capService()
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
                  self.peripheralManager === peripheral,
                  self.activeGeneration == capturedGen,
                  self.isReceiveActive else {
                if error == nil && PSM != 0 {
                    peripheral.unpublishL2CAPChannel(PSM)
                }
                return
            }
            self.isPublishingBleL2cap = false
            let phyGen = self.pendingBleL2capPhyGen
            guard error == nil, PSM != 0, phyGen != 0 else {
                if phyGen != 0 {
                    _ = MyceliumFFIBridge.peripheralCommand(
                        op: "airshare_phy_l2cap_exited",
                        payload: ["generation": NSNumber(value: phyGen)]
                    )
                    self.pendingBleL2capPhyGen = 0
                }
                return
            }
            let commitResp = MyceliumFFIBridge.peripheralCommand(
                op: "airshare_phy_commit_l2cap",
                payload: [
                    "generation": NSNumber(value: phyGen),
                    "psm": NSNumber(value: UInt16(PSM)),
                ]
            )
            guard MyceliumFFIBridge.jsonBool(commitResp, "accepted") else {
                peripheral.unpublishL2CAPChannel(PSM)
                return
            }
            self.publishedBlePsm = PSM
            var psmVal = PSM.bigEndian
            let psmData = Data(bytes: &psmVal, count: MemoryLayout<CBL2CAPPSM>.size)
            let char = CBMutableCharacteristic(
                type: Self.blePsmCharacteristicUUID,
                properties: [.read],
                value: psmData,
                permissions: [.readable]
            )
            let service = CBMutableService(type: Self.bleServiceUUID, primary: true)
            service.characteristics = [char]
            self.blePsmChar = char
            peripheral.removeAllServices()
            peripheral.add(service)
        }
    }

    nonisolated public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.peripheralManager === peripheral,
                  self.activeGeneration == capturedGen,
                  self.isReceiveActive,
                  service.uuid == Self.bleServiceUUID,
                  error == nil else {
                return
            }
            if !peripheral.isAdvertising {
                peripheral.startAdvertising([
                    CBAdvertisementDataServiceUUIDsKey: [Self.bleServiceUUID],
                    CBAdvertisementDataLocalNameKey: self.activeWindowSasLabel.isEmpty ? "Mycelium" : "Mycelium-\(self.activeWindowSasLabel)",
                ])
            }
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
                  self.peripheralManager === peripheral,
                  self.activeGeneration == capturedGen,
                  self.isReceiveActive else {
                channel.inputStream?.close()
                channel.outputStream?.close()
                return
            }
            self.attachL2capChannel(channel, outgoingPayload: nil, generation: capturedGen)
        }
    }

    nonisolated public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let capturedGen = generationGate.current()
        Task { @MainActor [weak self] in
            guard let self, self.centralManager === central else { return }
            self.centralPowerState = central.state
            if central.state != .poweredOn {
                self.isBleCentralScanning = false
                self.discoveredPeripherals.removeAll()
                self.discoveredPeers.removeAll { $0.transportKind == "ble" }
            }
            guard capturedGen != 0,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                return
            }
            if central.state == .poweredOn {
                self.startCentralScanIfNeeded()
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
        let name = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name ?? "Nearby Device"
        Task { @MainActor [weak self] in
            guard let self,
                  self.centralManager === central,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                return
            }
            self.discoveredPeripherals[peripheral.identifier] = peripheral
            let peer = DiscoveredAirSharePeer(
                id: "ble:\(peripheral.identifier.uuidString)",
                label: name,
                transportKind: "ble",
                blePsm: nil
            )
            if !self.discoveredPeers.contains(where: { $0.id == peer.id }) {
                self.discoveredPeers.append(peer)
            }
        }
    }

    nonisolated public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else {
            central.cancelPeripheralConnection(peripheral)
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.centralManager === central,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                central.cancelPeripheralConnection(peripheral)
                return
            }
            peripheral.delegate = self
            peripheral.discoverServices([Self.bleServiceUUID])
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0, error == nil, let services = peripheral.services else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                return
            }
            for svc in services where svc.uuid == Self.bleServiceUUID {
                peripheral.discoverCharacteristics([Self.blePsmCharacteristicUUID], for: svc)
            }
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0, error == nil, let chars = service.characteristics else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                return
            }
            for ch in chars where ch.uuid == Self.blePsmCharacteristicUUID {
                peripheral.readValue(for: ch)
            }
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0,
              error == nil,
              characteristic.uuid == Self.blePsmCharacteristicUUID,
              let data = characteristic.value,
              data.count >= 2 else { return }
        let psm = data.withUnsafeBytes { ptr -> CBL2CAPPSM in
            ptr.load(as: UInt16.self).bigEndian
        }
        guard psm != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                return
            }
            peripheral.openL2CAPChannel(psm)
        }
    }

    nonisolated public func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        let capturedGen = generationGate.current()
        guard error == nil, let channel else { return }
        guard capturedGen != 0 else {
            channel.inputStream?.close()
            channel.outputStream?.close()
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.activeGeneration == capturedGen,
                  self.isSendScanActive else {
                channel.inputStream?.close()
                channel.outputStream?.close()
                return
            }
            let payload = self.pendingOutgoingPayloads.removeValue(forKey: peripheral.identifier)
            self.attachL2capChannel(channel, outgoingPayload: payload, generation: capturedGen)
        }
    }

    private func attachL2capChannel(_ channel: CBL2CAPChannel, outgoingPayload: Data?, generation: UInt64) {
        guard isRunning, activeGeneration == generation else {
            channel.inputStream?.close()
            channel.outputStream?.close()
            return
        }
        let owner = L2capChannelOwner(
            channel: channel,
            outgoingPayload: outgoingPayload,
            onFramesDecoded: { [weak self] frames in
                Task { @MainActor [weak self] in
                    guard let self,
                          self.isRunning,
                          self.activeGeneration == generation else {
                        return
                    }
                    for text in frames {
                        self.onEnvelopeReceived?(text)
                    }
                }
            },
            onOwnerClosed: { [weak self] ownerId in
                Task { @MainActor [weak self] in
                    self?.activeL2capChannels.removeValue(forKey: ownerId)
                }
            }
        )
        activeL2capChannels[owner.id] = owner
        owner.open()
    }
}

// MARK: - MultipeerConnectivity Delegates

extension AppleProximityAirShareManager: MCSessionDelegate, MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate {
    nonisolated public func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {}

    nonisolated public func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0,
              let text = String(data: data, encoding: .utf8),
              !text.isEmpty else {
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isRunning,
                  self.activeGeneration == capturedGen,
                  self.mcSession === session else {
                return
            }
            self.onEnvelopeReceived?(text)
        }
    }

    nonisolated public func session(_ session: MCSession, didReceive stream: InputStream, withName streamName: String, fromPeer peerID: MCPeerID) {}
    nonisolated public func session(_ session: MCSession, didStartReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, with progress: Progress) {}
    nonisolated public func session(_ session: MCSession, didFinishReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?) {}

    nonisolated public func advertiser(
        _ advertiser: MCNearbyServiceAdvertiser,
        didReceiveInvitationFromPeer peerID: MCPeerID,
        withContext context: Data?,
        invitationHandler: @escaping (Bool, MCSession?) -> Void
    ) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else {
            invitationHandler(false, nil)
            return
        }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isRunning,
                  self.activeGeneration == capturedGen,
                  self.mcAdvertiser === advertiser,
                  let session = self.mcSession else {
                invitationHandler(false, nil)
                return
            }
            if let context, let text = String(data: context, encoding: .utf8), !text.isEmpty {
                self.onEnvelopeReceived?(text)
            }
            invitationHandler(true, session)
        }
    }

    nonisolated public func browser(
        _ browser: MCNearbyServiceBrowser,
        foundPeer peerID: MCPeerID,
        withDiscoveryInfo info: [String: String]?
    ) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isRunning,
                  self.activeGeneration == capturedGen,
                  self.mcBrowser === browser else {
                return
            }
            let id = "mc:\(peerID.displayName)"
            self.mcPeers[id] = peerID
            let entry = DiscoveredAirSharePeer(id: id, label: peerID.displayName, transportKind: "multipeer", blePsm: nil)
            if !self.discoveredPeers.contains(where: { $0.id == id }) {
                self.discoveredPeers.append(entry)
            }
        }
    }

    nonisolated public func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {
        let capturedGen = generationGate.current()
        guard capturedGen != 0 else { return }
        Task { @MainActor [weak self] in
            guard let self,
                  self.isRunning,
                  self.activeGeneration == capturedGen,
                  self.mcBrowser === browser else {
                return
            }
            let id = "mc:\(peerID.displayName)"
            self.mcPeers.removeValue(forKey: id)
            self.discoveredPeers.removeAll { $0.id == id }
        }
    }
}

// MARK: - System Share Sheet Helper (`UIActivityViewController`)

#if os(iOS)
public struct MyceliumActivityShareSheet: UIViewControllerRepresentable {
    public let activityItems: [Any]
    public var onComplete: (() -> Void)? = nil

    public init(activityItems: [Any], onComplete: (() -> Void)? = nil) {
        self.activityItems = activityItems
        self.onComplete = onComplete
    }

    public func makeUIViewController(context: Context) -> UIActivityViewController {
        let vc = UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
        vc.completionWithItemsHandler = { _, _, _, _ in
            onComplete?()
        }
        return vc
    }

    public func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
#else
public struct MyceliumActivityShareSheet: View {
    public let activityItems: [Any]
    public var onComplete: (() -> Void)? = nil

    public init(activityItems: [Any], onComplete: (() -> Void)? = nil) {
        self.activityItems = activityItems
        self.onComplete = onComplete
    }

    public var body: some View {
        let textItems = activityItems.compactMap { $0 as? String }
        let urlItems = activityItems.compactMap { $0 as? URL }
        VStack(spacing: 16) {
            Text("Share").font(.headline)
            if let firstUrl = urlItems.first {
                ShareLink(item: firstUrl) {
                    Label("Open Share Menu", systemImage: "square.and.arrow.up")
                }
            } else if let first = textItems.first {
                ShareLink(item: first) {
                    Label("Open Share Menu", systemImage: "square.and.arrow.up")
                }
            }
            Button("Done") { onComplete?() }
        }
        .padding(24)
    }
}
#endif

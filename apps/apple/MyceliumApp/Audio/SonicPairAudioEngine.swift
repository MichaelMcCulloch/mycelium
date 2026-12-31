// SPDX-License-Identifier: AGPL-3.0-or-later
// SonicPairAudioEngine — 48,000 Hz PCM_16BIT Mono AVAudioEngine Hardware Pump
//
// Delegates session generation fencing, bounded rolling PCM window management,
// RMS energy smoothing, and Dual-Chirp + 8-Subband 16-MFSK + Reed-Solomon decode cadence
// directly to Rust's verified `UnifiedClientPeripheralEngine` (`sonic_*`).

import AVFoundation
import Combine
import Foundation

public enum SonicSessionState: Equatable, Sendable {
    case idle
    case playing(generation: UInt64)
    case listening(generation: UInt64)

    public var generation: UInt64? {
        switch self {
        case .idle:
            return nil
        case .playing(let gen), .listening(let gen):
            return gen
        }
    }
}

/// Lock-protected generation mirror read synchronously from the real-time `AVAudioEngine` tap
/// and `decodeQueue` blocks so stopped or superseded sessions drop buffers before FFI ingress.
private final class SonicHardwareTapGate: @unchecked Sendable {
    private let lock = NSLock()
    private var activeListeningGeneration: UInt64 = 0

    func setListeningGeneration(_ generation: UInt64) {
        lock.lock()
        activeListeningGeneration = generation
        lock.unlock()
    }

    func isListening(generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generation != 0 && activeListeningGeneration == generation
    }
}

@MainActor
public final class SonicPairAudioEngine: ObservableObject {
    public static let sampleRateHz: Double = 48_000.0

    @Published public private(set) var sessionState: SonicSessionState = .idle
    @Published public private(set) var isPlayingChime: Bool = false
    @Published public private(set) var isListening: Bool = false
    @Published public private(set) var rmsLevel: Float = 0.0
    @Published public private(set) var isDecodingPulse: Bool = false
    @Published public private(set) var statusHint: String = "Hold your phones near each other"

    private nonisolated let tapGate = SonicHardwareTapGate()

    private var playbackEngine: AVAudioEngine?
    private var playerNode: AVAudioPlayerNode?
    private var captureEngine: AVAudioEngine?
    private let decodeQueue = DispatchQueue(label: "org.mycelium.apple.sonic.decode", qos: .userInitiated)

    public init() {}

    private func applySessionState(_ next: SonicSessionState) {
        switch next {
        case .idle:
            tapGate.setListeningGeneration(0)
            sessionState = .idle
            isPlayingChime = false
            isListening = false
        case .playing(let gen):
            tapGate.setListeningGeneration(0)
            sessionState = .playing(generation: gen)
            isPlayingChime = true
            isListening = false
        case .listening(let gen):
            tapGate.setListeningGeneration(gen)
            sessionState = .listening(generation: gen)
            isPlayingChime = false
            isListening = true
        }
    }

    private func deactivateAudioSessionIfIdle() {
        guard sessionState == .idle else { return }
        #if os(iOS)
        try? AVAudioSession.sharedInstance().setActive(false, options: [.notifyOthersOnDeactivation])
        #endif
    }

    // MARK: - 48,000 Hz PCM_16BIT Mono Chime Playback (`sonic_start_playing` / `sonic_stop_if_gen`)

    public func playInviteChime(uri: String) {
        guard !uri.isEmpty else { return }
        stopAllSessions()

        guard let pcmLeData = MyceliumFFIBridge.encodeSonicPcm(uri: uri),
              pcmLeData.count >= 2 else {
            self.statusHint = "Could not prepare nearby sound"
            deactivateAudioSessionIfIdle()
            return
        }

        let startResp = MyceliumFFIBridge.peripheralCommand(op: "sonic_start_playing")
        guard MyceliumFFIBridge.jsonBool(startResp, "ok"),
              let sonicObj = startResp["sonic"] as? [String: Any],
              let capturedGen = MyceliumFFIBridge.jsonUInt64(sonicObj, "generation"),
              capturedGen > 0 else {
            self.statusHint = "Speaker unavailable right now"
            deactivateAudioSessionIfIdle()
            return
        }

        #if os(iOS)
        try? AVAudioSession.sharedInstance().setCategory(.playAndRecord, mode: .default, options: [.defaultToSpeaker])
        try? AVAudioSession.sharedInstance().setPreferredSampleRate(Self.sampleRateHz)
        try? AVAudioSession.sharedInstance().setActive(true)
        #endif

        guard let pcm16Format = AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: Self.sampleRateHz,
            channels: 1,
            interleaved: true
        ),
        let floatFormat = AVAudioFormat(
            commonFormat: .pcmFormatFloat32,
            sampleRate: Self.sampleRateHz,
            channels: 1,
            interleaved: false
        ) else {
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "sonic_stop_if_gen",
                payload: ["generation": NSNumber(value: capturedGen)]
            )
            deactivateAudioSessionIfIdle()
            return
        }

        let frameCount = AVAudioFrameCount(pcmLeData.count / MemoryLayout<Int16>.size)
        guard let int16Buffer = AVAudioPCMBuffer(pcmFormat: pcm16Format, frameCapacity: frameCount),
              let dstInt16 = int16Buffer.int16ChannelData?[0] else {
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "sonic_stop_if_gen",
                payload: ["generation": NSNumber(value: capturedGen)]
            )
            deactivateAudioSessionIfIdle()
            return
        }
        int16Buffer.frameLength = frameCount
        pcmLeData.withUnsafeBytes { rawBuf in
            if let src = rawBuf.bindMemory(to: Int16.self).baseAddress {
                dstInt16.update(from: src, count: Int(frameCount))
            }
        }

        guard let floatBuffer = AVAudioPCMBuffer(pcmFormat: floatFormat, frameCapacity: frameCount),
              let converter = AVAudioConverter(from: pcm16Format, to: floatFormat) else {
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "sonic_stop_if_gen",
                payload: ["generation": NSNumber(value: capturedGen)]
            )
            deactivateAudioSessionIfIdle()
            return
        }
        var conversionError: NSError?
        _ = converter.convert(to: floatBuffer, error: &conversionError) { _, outStatus in
            outStatus.pointee = .haveData
            return int16Buffer
        }

        let engine = AVAudioEngine()
        let player = AVAudioPlayerNode()
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: floatFormat)

        do {
            try engine.start()
            self.playbackEngine = engine
            self.playerNode = player
            self.rmsLevel = 0.0
            self.isDecodingPulse = false
            self.applySessionState(.playing(generation: capturedGen))
            self.statusHint = "Playing sound for nearby friends..."

            player.scheduleBuffer(floatBuffer) { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self,
                          self.sessionState == .playing(generation: capturedGen),
                          self.playerNode === player else {
                        return
                    }
                    self.stopPlayback(expectedGeneration: capturedGen)
                    self.statusHint = "Sound sent — tap again to replay"
                }
            }
            player.play()
        } catch {
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "sonic_stop_if_gen",
                payload: ["generation": NSNumber(value: capturedGen)]
            )
            self.applySessionState(.idle)
            self.statusHint = "Speaker unavailable right now"
            deactivateAudioSessionIfIdle()
        }
    }

    public func stopPlayback() {
        stopPlayback(expectedGeneration: nil)
    }

    private func stopPlayback(expectedGeneration: UInt64?) {
        let activeGen: UInt64
        if let expectedGeneration {
            guard sessionState == .playing(generation: expectedGeneration) else { return }
            activeGen = expectedGeneration
        } else {
            guard case .playing(let gen) = sessionState else {
                if playerNode != nil || playbackEngine != nil {
                    playerNode?.stop()
                    playbackEngine?.stop()
                    playerNode = nil
                    playbackEngine = nil
                }
                return
            }
            activeGen = gen
        }
        _ = MyceliumFFIBridge.peripheralCommand(
            op: "sonic_stop_if_gen",
            payload: ["generation": NSNumber(value: activeGen)]
        )
        playerNode?.stop()
        playbackEngine?.stop()
        playerNode = nil
        playbackEngine = nil
        applySessionState(.idle)
        deactivateAudioSessionIfIdle()
    }

    // MARK: - 48,000 Hz PCM_16BIT Mono Microphone Pump (`sonic_start_listening` / `sonic_ingest_pcm16le`)

    public func startListening(onFriendInviteDecoded: @escaping @MainActor (String) -> Void) {
        stopAllSessions()
        rmsLevel = 0.0
        isDecodingPulse = false

        #if os(iOS)
        try? AVAudioSession.sharedInstance().setCategory(.playAndRecord, mode: .measurement, options: [.defaultToSpeaker])
        try? AVAudioSession.sharedInstance().setPreferredSampleRate(Self.sampleRateHz)
        try? AVAudioSession.sharedInstance().setActive(true)
        #endif

        let engine = AVAudioEngine()
        let inputNode = engine.inputNode
        let hwFormat = inputNode.outputFormat(forBus: 0)
        guard hwFormat.sampleRate > 0,
              let targetPcm16Mono = AVAudioFormat(
                  commonFormat: .pcmFormatInt16,
                  sampleRate: Self.sampleRateHz,
                  channels: 1,
                  interleaved: true
              ),
              let converter = AVAudioConverter(from: hwFormat, to: targetPcm16Mono) else {
            self.statusHint = "Microphone unavailable right now"
            deactivateAudioSessionIfIdle()
            return
        }

        let startResp = MyceliumFFIBridge.peripheralCommand(op: "sonic_start_listening")
        guard MyceliumFFIBridge.jsonBool(startResp, "ok"),
              let sonicObj = startResp["sonic"] as? [String: Any],
              let capturedGen = MyceliumFFIBridge.jsonUInt64(sonicObj, "generation"),
              capturedGen > 0 else {
            self.statusHint = "Microphone unavailable right now"
            deactivateAudioSessionIfIdle()
            return
        }

        let gate = self.tapGate
        let queue = self.decodeQueue
        let sampleRateHz = Self.sampleRateHz

        // Arm the hardware tap gate prior to installing the tap so initial chunks carry `capturedGen`.
        applySessionState(.listening(generation: capturedGen))

        inputNode.installTap(onBus: 0, bufferSize: 4096, format: hwFormat) { [weak self] buffer, _ in
            guard gate.isListening(generation: capturedGen) else { return }

            let ratio = sampleRateHz / hwFormat.sampleRate
            let outCapacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio + 64)
            guard let converted = AVAudioPCMBuffer(pcmFormat: targetPcm16Mono, frameCapacity: outCapacity) else {
                return
            }

            var provided = false
            var convErr: NSError?
            _ = converter.convert(to: converted, error: &convErr) { _, outStatus in
                if provided {
                    outStatus.pointee = .noDataNow
                    return nil
                }
                provided = true
                outStatus.pointee = .haveData
                return buffer
            }

            let count = Int(converted.frameLength)
            guard count > 0, let ch0 = converted.int16ChannelData?[0] else { return }

            var pcmLeBytes = Data(count: count * MemoryLayout<Int16>.size)
            pcmLeBytes.withUnsafeMutableBytes { dstRaw in
                guard let dst = dstRaw.bindMemory(to: UInt16.self).baseAddress else { return }
                for idx in 0..<count {
                    dst[idx] = UInt16(bitPattern: ch0[idx]).littleEndian
                }
            }
            let pcmBase64 = pcmLeBytes.base64EncodedString()

            queue.async { [weak self] in
                guard gate.isListening(generation: capturedGen) else { return }
                let resp = MyceliumFFIBridge.peripheralCommand(
                    op: "sonic_ingest_pcm16le",
                    payload: [
                        "generation": NSNumber(value: capturedGen),
                        "pcmBase64": pcmBase64,
                        "sampleRateHz": NSNumber(value: UInt32(sampleRateHz)),
                    ]
                )
                guard MyceliumFFIBridge.jsonBool(resp, "ok"),
                      let outcome = resp["outcome"] as? [String: Any],
                      MyceliumFFIBridge.jsonBool(outcome, "accepted") else {
                    return
                }
                let nextRms = MyceliumFFIBridge.jsonFloat(outcome, "signalRms", default: 0.0)
                let decodeTriggered = MyceliumFFIBridge.jsonBool(outcome, "decodeTriggered")
                let detectedUri = (outcome["detectedInviteUri"] as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)

                if let decodedUri = detectedUri, !decodedUri.isEmpty {
                    gate.setListeningGeneration(0)
                    Task { @MainActor [weak self] in
                        guard let self, self.sessionState == .listening(generation: capturedGen) else { return }
                        self.teardownCaptureHardwareAndResetState()
                        self.statusHint = "Connected!"
                        onFriendInviteDecoded(decodedUri)
                    }
                    return
                }

                Task { @MainActor [weak self] in
                    guard let self, self.sessionState == .listening(generation: capturedGen) else { return }
                    self.rmsLevel = nextRms
                    if decodeTriggered {
                        self.isDecodingPulse = true
                        try? await Task.sleep(nanoseconds: 240_000_000)
                        guard self.sessionState == .listening(generation: capturedGen) else { return }
                        self.isDecodingPulse = false
                    }
                }
            }
        }

        do {
            try engine.start()
            self.captureEngine = engine
            self.rmsLevel = 0.0
            self.isDecodingPulse = false
            self.statusHint = "Listening for a friend's nearby sound..."
        } catch {
            inputNode.removeTap(onBus: 0)
            _ = MyceliumFFIBridge.peripheralCommand(
                op: "sonic_stop_if_gen",
                payload: ["generation": NSNumber(value: capturedGen)]
            )
            self.applySessionState(.idle)
            self.rmsLevel = 0.0
            self.isDecodingPulse = false
            self.statusHint = "Allow microphone access in Settings to connect with Sound"
            deactivateAudioSessionIfIdle()
        }
    }

    public func stopListening() {
        stopListening(expectedGeneration: nil)
    }

    private func stopListening(expectedGeneration: UInt64?) {
        let activeGen: UInt64
        if let expectedGeneration {
            guard sessionState == .listening(generation: expectedGeneration) else { return }
            activeGen = expectedGeneration
        } else {
            guard case .listening(let gen) = sessionState else {
                if let engine = captureEngine {
                    engine.inputNode.removeTap(onBus: 0)
                    engine.stop()
                    captureEngine = nil
                }
                return
            }
            activeGen = gen
        }
        _ = MyceliumFFIBridge.peripheralCommand(
            op: "sonic_stop_if_gen",
            payload: ["generation": NSNumber(value: activeGen)]
        )
        teardownCaptureHardwareAndResetState()
    }

    private func teardownCaptureHardwareAndResetState() {
        if let engine = captureEngine {
            engine.inputNode.removeTap(onBus: 0)
            engine.stop()
        }
        captureEngine = nil
        rmsLevel = 0.0
        isDecodingPulse = false
        applySessionState(.idle)
        deactivateAudioSessionIfIdle()
    }

    private func stopAllSessions() {
        if sessionState != .idle {
            _ = MyceliumFFIBridge.peripheralCommand(op: "sonic_stop_all")
        }
        playerNode?.stop()
        playbackEngine?.stop()
        playerNode = nil
        playbackEngine = nil
        if let engine = captureEngine {
            engine.inputNode.removeTap(onBus: 0)
            engine.stop()
        }
        captureEngine = nil
        rmsLevel = 0.0
        isDecodingPulse = false
        applySessionState(.idle)
    }
}

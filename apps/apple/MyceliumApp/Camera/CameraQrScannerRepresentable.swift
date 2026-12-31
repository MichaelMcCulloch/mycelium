// SPDX-License-Identifier: AGPL-3.0-or-later
// CameraQrScannerRepresentable — Native AVCaptureSession QR Scanner
//
// Captures `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` frames and feeds plane-0 Y
// luminance directly into `mycelium_apple_decode_qr_luminance` (pure-Rust integral-image,
// rotation-invariant, perspective-homography + Reed-Solomon QR decoder).

import AVFoundation
import CoreVideo
import Foundation
import SwiftUI

public enum CameraState: Equatable, Sendable {
    case idle
    case requestingPermission(generation: UInt64)
    case running(generation: UInt64)
    case stopped(generation: UInt64)
}

public final class QrLuminanceFrameAnalyzer: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    public let session = AVCaptureSession()
    private let sessionQueue = DispatchQueue(label: "org.mycelium.apple.camera.session", qos: .userInitiated)
    private let frameQueue = DispatchQueue(label: "org.mycelium.apple.camera.luminance", qos: .userInteractive)
    private let stateLock = NSLock()
    private var cameraState: CameraState = .idle
    private var generationCounter: UInt64 = 0
    private var isSessionConfigured = false
    private var isDecodingFrame = false
    private var scanArmed = false
    private let shouldAcceptCode: @Sendable (String) -> Bool
    private let onQrCodeDetected: @Sendable (String) -> Void

    public init(
        shouldAcceptCode: @escaping @Sendable (String) -> Bool = { _ in true },
        onQrCodeDetected: @escaping @Sendable (String) -> Void
    ) {
        self.shouldAcceptCode = shouldAcceptCode
        self.onQrCodeDetected = onQrCodeDetected
        super.init()
    }

    private func nextGenerationLocked() -> UInt64 {
        generationCounter &+= 1
        if generationCounter == 0 {
            generationCounter = 1
        }
        return generationCounter
    }

    public func rearmScan() {
        stateLock.lock()
        if case .running = cameraState {
            scanArmed = true
        }
        stateLock.unlock()
    }

    public func startRunning() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            switch self.cameraState {
            case .running:
                if self.session.isRunning {
                    self.scanArmed = true
                    self.stateLock.unlock()
                    return
                }
            case .requestingPermission:
                self.stateLock.unlock()
                return
            case .idle, .stopped:
                break
            }

            let gen = self.nextGenerationLocked()
            self.isDecodingFrame = false
            self.scanArmed = false
            let status = AVCaptureDevice.authorizationStatus(for: .video)
            switch status {
            case .notDetermined:
                // Never start an empty AVCaptureSession while waiting on the OS permission prompt.
                self.cameraState = .requestingPermission(generation: gen)
                self.stateLock.unlock()
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    guard let self else { return }
                    self.sessionQueue.async { [weak self] in
                        guard let self else { return }
                        self.stateLock.lock()
                        // If the scanner was dismissed while the prompt was open, abort cleanly.
                        guard self.cameraState == .requestingPermission(generation: gen) else {
                            self.stateLock.unlock()
                            return
                        }
                        guard granted else {
                            self.cameraState = .stopped(generation: gen)
                            self.stateLock.unlock()
                            return
                        }
                        self.stateLock.unlock()
                        self.configureAndStartAuthorizedSession(generation: gen)
                    }
                }
            case .authorized:
                self.cameraState = .running(generation: gen)
                self.scanArmed = true
                self.stateLock.unlock()
                self.configureAndStartAuthorizedSession(generation: gen)
            case .denied, .restricted:
                self.cameraState = .stopped(generation: gen)
                self.stateLock.unlock()
            @unknown default:
                self.cameraState = .stopped(generation: gen)
                self.stateLock.unlock()
            }
        }
    }

    public func stopRunning() {
        stateLock.lock()
        let stopGen: UInt64
        switch cameraState {
        case .idle:
            stopGen = nextGenerationLocked()
        case .requestingPermission(let gen), .running(let gen), .stopped(let gen):
            stopGen = gen
        }
        cameraState = .stopped(generation: stopGen)
        scanArmed = false
        stateLock.unlock()

        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let shouldStopSession: Bool
            switch self.cameraState {
            case .running, .requestingPermission:
                shouldStopSession = false
            case .idle, .stopped:
                shouldStopSession = true
            }
            self.stateLock.unlock()
            if shouldStopSession && self.session.isRunning {
                self.session.stopRunning()
            }
        }
    }

    private func configureAndStartAuthorizedSession(generation gen: UInt64) {
        stateLock.lock()
        switch cameraState {
        case .requestingPermission(let activeGen), .running(let activeGen):
            guard activeGen == gen else {
                stateLock.unlock()
                return
            }
        case .idle, .stopped:
            stateLock.unlock()
            return
        }
        let needsConfig = !isSessionConfigured
        stateLock.unlock()

        if needsConfig {
            session.beginConfiguration()
            if session.canSetSessionPreset(.vga640x480) {
                session.sessionPreset = .vga640x480
            }

            var addedInput = !session.inputs.isEmpty
            if !addedInput,
               let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video),
               let input = try? AVCaptureDeviceInput(device: camera),
               session.canAddInput(input) {
                session.addInput(input)
                addedInput = true
            }

            var addedOutput = !session.outputs.isEmpty
            if !addedOutput {
                let videoOutput = AVCaptureVideoDataOutput()
                videoOutput.alwaysDiscardsLateVideoFrames = true
                videoOutput.videoSettings = [
                    kCVPixelBufferPixelFormatTypeKey as String: NSNumber(
                        value: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
                    )
                ]
                videoOutput.setSampleBufferDelegate(self, queue: frameQueue)
                if session.canAddOutput(videoOutput) {
                    session.addOutput(videoOutput)
                    addedOutput = true
                }
            }
            session.commitConfiguration()

            stateLock.lock()
            isSessionConfigured = addedInput && addedOutput
            if !isSessionConfigured {
                cameraState = .stopped(generation: gen)
                scanArmed = false
                stateLock.unlock()
                return
            }
            stateLock.unlock()
        }

        stateLock.lock()
        switch cameraState {
        case .requestingPermission(let activeGen), .running(let activeGen):
            guard activeGen == gen else {
                stateLock.unlock()
                return
            }
            cameraState = .running(generation: gen)
            scanArmed = true
            stateLock.unlock()
        case .idle, .stopped:
            stateLock.unlock()
            return
        }

        if !session.isRunning {
            session.startRunning()
        }
    }

    public func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        stateLock.lock()
        guard case .running(let frameGen) = cameraState,
              scanArmed,
              !isDecodingFrame else {
            stateLock.unlock()
            return
        }
        isDecodingFrame = true
        stateLock.unlock()
        defer {
            stateLock.lock()
            isDecodingFrame = false
            stateLock.unlock()
        }

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        guard CVPixelBufferGetPlaneCount(pixelBuffer) >= 1 else { return }

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        guard let plane0Raw = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0) else { return }
        let width = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
        let height = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
        let rowStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
        let bufferLength = height * rowStride
        let luminancePtr = plane0Raw.assumingMemoryBound(to: UInt8.self)

        if let decoded = MyceliumFFIBridge.decodeQrLuminance(
            baseAddress: luminancePtr,
            bufferLength: bufferLength,
            width: width,
            height: height,
            rowStride: rowStride
        ), shouldAcceptCode(decoded) {
            stateLock.lock()
            guard cameraState == .running(generation: frameGen), scanArmed else {
                stateLock.unlock()
                return
            }
            scanArmed = false
            stateLock.unlock()

            let callback = onQrCodeDetected
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.stateLock.lock()
                let stillRunning = (self.cameraState == .running(generation: frameGen))
                self.stateLock.unlock()
                guard stillRunning else { return }
                #if canImport(UIKit) && !os(macOS)
                let generator = UINotificationFeedbackGenerator()
                generator.notificationOccurred(.success)
                #endif
                callback(decoded)
            }
        }
    }
}

#if canImport(UIKit)
import UIKit

public final class CameraPreviewUIView: UIView {
    public override class var layerClass: AnyClass {
        AVCaptureVideoPreviewLayer.self
    }

    public var previewLayer: AVCaptureVideoPreviewLayer {
        layer as! AVCaptureVideoPreviewLayer
    }
}

public struct CameraQrScannerRepresentable: UIViewRepresentable {
    public var rearmToken: UInt64
    public let shouldAcceptCode: @Sendable (String) -> Bool
    public let onCodeScanned: @Sendable (String) -> Void

    public init(
        rearmToken: UInt64 = 0,
        shouldAcceptCode: @escaping @Sendable (String) -> Bool = { _ in true },
        onCodeScanned: @escaping @Sendable (String) -> Void
    ) {
        self.rearmToken = rearmToken
        self.shouldAcceptCode = shouldAcceptCode
        self.onCodeScanned = onCodeScanned
    }

    public final class Coordinator {
        let analyzer: QrLuminanceFrameAnalyzer
        var lastRearmToken: UInt64
        init(
            rearmToken: UInt64,
            shouldAcceptCode: @escaping @Sendable (String) -> Bool,
            onCodeScanned: @escaping @Sendable (String) -> Void
        ) {
            self.lastRearmToken = rearmToken
            self.analyzer = QrLuminanceFrameAnalyzer(
                shouldAcceptCode: shouldAcceptCode,
                onQrCodeDetected: onCodeScanned
            )
        }
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(rearmToken: rearmToken, shouldAcceptCode: shouldAcceptCode, onCodeScanned: onCodeScanned)
    }

    public func makeUIView(context: Context) -> CameraPreviewUIView {
        let view = CameraPreviewUIView()
        view.backgroundColor = UIColor(red: 0.08, green: 0.12, blue: 0.17, alpha: 1.0)
        view.previewLayer.session = context.coordinator.analyzer.session
        view.previewLayer.videoGravity = .resizeAspectFill
        context.coordinator.analyzer.startRunning()
        return view
    }

    public func updateUIView(_ uiView: CameraPreviewUIView, context: Context) {
        if context.coordinator.lastRearmToken != rearmToken {
            context.coordinator.lastRearmToken = rearmToken
            context.coordinator.analyzer.rearmScan()
        }
    }

    public static func dismantleUIView(_ uiView: CameraPreviewUIView, coordinator: Coordinator) {
        coordinator.analyzer.stopRunning()
    }
}

#elseif canImport(AppKit)
import AppKit

public final class CameraPreviewNSView: NSView {
    public let previewLayer = AVCaptureVideoPreviewLayer()

    public override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        previewLayer.videoGravity = .resizeAspectFill
        layer = previewLayer
    }

    public required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }
}

public struct CameraQrScannerRepresentable: NSViewRepresentable {
    public var rearmToken: UInt64
    public let shouldAcceptCode: @Sendable (String) -> Bool
    public let onCodeScanned: @Sendable (String) -> Void

    public init(
        rearmToken: UInt64 = 0,
        shouldAcceptCode: @escaping @Sendable (String) -> Bool = { _ in true },
        onCodeScanned: @escaping @Sendable (String) -> Void
    ) {
        self.rearmToken = rearmToken
        self.shouldAcceptCode = shouldAcceptCode
        self.onCodeScanned = onCodeScanned
    }

    public final class Coordinator {
        let analyzer: QrLuminanceFrameAnalyzer
        var lastRearmToken: UInt64
        init(
            rearmToken: UInt64,
            shouldAcceptCode: @escaping @Sendable (String) -> Bool,
            onCodeScanned: @escaping @Sendable (String) -> Void
        ) {
            self.lastRearmToken = rearmToken
            self.analyzer = QrLuminanceFrameAnalyzer(
                shouldAcceptCode: shouldAcceptCode,
                onQrCodeDetected: onCodeScanned
            )
        }
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(rearmToken: rearmToken, shouldAcceptCode: shouldAcceptCode, onCodeScanned: onCodeScanned)
    }

    public func makeNSView(context: Context) -> CameraPreviewNSView {
        let view = CameraPreviewNSView(frame: .zero)
        view.previewLayer.session = context.coordinator.analyzer.session
        context.coordinator.analyzer.startRunning()
        return view
    }

    public func updateNSView(_ nsView: CameraPreviewNSView, context: Context) {
        if context.coordinator.lastRearmToken != rearmToken {
            context.coordinator.lastRearmToken = rearmToken
            context.coordinator.analyzer.rearmScan()
        }
    }

    public static func dismantleNSView(_ nsView: CameraPreviewNSView, coordinator: Coordinator) {
        coordinator.analyzer.stopRunning()
    }
}
#endif

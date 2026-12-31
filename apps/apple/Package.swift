// swift-tools-version: 5.9
// SPDX-License-Identifier: AGPL-3.0-or-later

import Foundation
import PackageDescription

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let xcframeworkPath = packageDir
    .appendingPathComponent("Frameworks/MyceliumAppleFFI.xcframework")
    .path
let hasPrebuiltXCFramework = FileManager.default.fileExists(atPath: xcframeworkPath)

var targets: [Target] = []

if hasPrebuiltXCFramework {
    targets.append(
        .binaryTarget(
            name: "CMyceliumAppleFFI",
            path: "Frameworks/MyceliumAppleFFI.xcframework"
        )
    )
} else {
    targets.append(
        .systemLibrary(
            name: "CMyceliumAppleFFI",
            path: "include"
        )
    )
}

targets.append(
    .executableTarget(
        name: "MyceliumApp",
        dependencies: ["CMyceliumAppleFFI"],
        path: "MyceliumApp",
        resources: [
            .process("PrivacyInfo.xcprivacy"),
            .process("Assets.xcassets")
        ],
        linkerSettings: [
            .linkedFramework("SwiftUI"),
            .linkedFramework("CryptoKit"),
            .linkedFramework("Security"),
            .linkedFramework("LocalAuthentication"),
            .linkedFramework("DeviceCheck", .when(platforms: [.iOS, .macOS])),
            .linkedFramework("Network"),
            .linkedFramework("MultipeerConnectivity"),
            .linkedFramework("CoreBluetooth"),
            .linkedFramework("NetworkExtension", .when(platforms: [.iOS])),
            .linkedFramework("AVFoundation"),
            .linkedFramework("PhotosUI")
        ]
    )
)

let package = Package(
    name: "MyceliumApple",
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .executable(name: "MyceliumApp", targets: ["MyceliumApp"])
    ],
    targets: targets
)

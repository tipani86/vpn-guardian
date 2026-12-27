// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "VPNGuardian",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "VPNGuardianCore", targets: ["VPNGuardianCore"]),
        .executable(name: "VPNGuardian", targets: ["VPNGuardian"]),
    ],
    targets: [
        .target(name: "VPNGuardianCore"),
        .executableTarget(name: "VPNGuardian", dependencies: ["VPNGuardianCore"]),
        .testTarget(name: "VPNGuardianCoreTests", dependencies: ["VPNGuardianCore"]),
    ]
)

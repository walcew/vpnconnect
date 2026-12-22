// swift-tools-version:5.9
// A casca SwiftUI (ADR 0006). Não compile à mão: macos/build.sh gera os bindings e entrega a
// biblioteca Rust ao linker.
import PackageDescription

let package = Package(
    name: "VPNConnect",
    platforms: [.macOS(.v13)],
    targets: [
        .systemLibrary(name: "vpnconnect_coreFFI", path: "Bindings/vpnconnect_coreFFI"),
        .target(name: "VPNConnectCore", dependencies: ["vpnconnect_coreFFI"], path: "Bindings/VPNConnectCore"),
        .executableTarget(
            name: "VPNConnect",
            dependencies: ["VPNConnectCore"],
            linkerSettings: [.linkedFramework("Security")]
        ),
    ]
)

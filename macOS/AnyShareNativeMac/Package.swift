// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AnyShareNativeMac",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "AnyShareFileProviderCore", targets: ["AnyShareFileProviderCore"]),
    ],
    targets: [
        .target(name: "AnyShareFileProviderCore"),
        .testTarget(
            name: "AnyShareFileProviderCoreTests",
            dependencies: ["AnyShareFileProviderCore"]
        ),
    ]
)

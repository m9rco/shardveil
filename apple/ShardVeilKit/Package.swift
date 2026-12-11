// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "ShardVeilKit",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "ShardVeilKit", targets: ["ShardVeilKit"]),
    ],
    targets: [
        .target(
            name: "ShardVeilKit",
            path: "Sources/ShardVeilKit"
        ),
        .testTarget(
            name: "ShardVeilKitTests",
            dependencies: ["ShardVeilKit"],
            path: "Tests/ShardVeilKitTests"
        ),
    ]
)

// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "pbsnap",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .executable(name: "pbsnap", targets: ["pbsnap"]),
        .executable(name: "pbfixture", targets: ["pbfixture"]),
    ],
    targets: [
        .executableTarget(
            name: "pbsnap",
            path: ".",
            exclude: ["pbfixture.swift", "test-pbsnap.sh", ".gitignore"],
            sources: ["pbsnap.swift"]
        ),
        .executableTarget(
            name: "pbfixture",
            path: ".",
            exclude: ["pbsnap.swift", "test-pbsnap.sh", ".gitignore"],
            sources: ["pbfixture.swift"]
        ),
    ]
)

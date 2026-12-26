// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "TunnelCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "TunnelCore", targets: ["TunnelCore"]),
        .executable(name: "tunnelcore-cli", targets: ["tunnelcore-cli"]),
    ],
    dependencies: [
        // Fork of apple/swift-nio-ssh 0.15.0 that adds:
        //   * the hybrid post-quantum key exchange `mlkem768x25519-sha256`
        //     (negotiated with OpenSSH >= 9.9; enabled on iOS 26+ / macOS 26+ / Linux)
        //   * RSA client key authentication
        // The fork is source-available on GitHub and pinned to an exact tag.
        .package(url: "https://github.com/lograker/swift-nio-ssh.git", exact: "0.15.0-rsa.5"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.81.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.5.1"),
    ],
    targets: [
        // OpenBSD bcrypt_pbkdf + Blowfish C sources (ISC-style licence), vendored so
        // passphrase-protected OpenSSH private keys can be decrypted/encrypted on-device.
        .target(
            name: "CTunnelBcrypt",
            path: "Sources/CTunnelBcrypt",
            exclude: ["LICENSE.txt"]
        ),
        .target(
            name: "TunnelCore",
            dependencies: [
                "CTunnelBcrypt",
                .product(name: "NIOSSH", package: "swift-nio-ssh"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
                .product(name: "Crypto", package: "swift-crypto"),
            ]
        ),
        .executableTarget(
            name: "tunnelcore-cli",
            dependencies: ["TunnelCore"]
        ),
        .testTarget(
            name: "TunnelCoreTests",
            dependencies: [
                "TunnelCore",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOSSH", package: "swift-nio-ssh"),
            ]
        ),
    ]
)

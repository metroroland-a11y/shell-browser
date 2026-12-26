import Foundation
import Crypto
import NIOSSH

/// A freshly generated Ed25519 key pair in OpenSSH formats.
public struct GeneratedEd25519Key: Sendable, Equatable {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` (unencrypted) — same format as `~/.ssh/id_ed25519`.
    public let privateKeyPEM: String
    /// `ssh-ed25519 AAAA... comment` — paste this into the server's `authorized_keys`.
    public let publicKeyOpenSSH: String
    /// `SHA256:...` fingerprint of the public key.
    public let fingerprint: String

    public init(privateKeyPEM: String, publicKeyOpenSSH: String, fingerprint: String) {
        self.privateKeyPEM = privateKeyPEM
        self.publicKeyOpenSSH = publicKeyOpenSSH
        self.fingerprint = fingerprint
    }
}

/// Generates SSH key pairs entirely on-device (CryptoKit / swift-crypto).
/// The private key never leaves the phone unless the user explicitly copies/share it.
public enum OpenSSHKeyGenerator {

    /// Generates a new Ed25519 key pair and encodes the private key in the unencrypted
    /// OpenSSH `openssh-key-v1` format accepted by `ssh-keygen` and OpenSSH servers.
    public static func generateEd25519(comment: String = "sshtunnel@iphone") -> GeneratedEd25519Key {
        let privateKey = Curve25519.Signing.PrivateKey()
        let seed = Array(privateKey.rawRepresentation)
        let publicKey = Array(privateKey.publicKey.rawRepresentation)
        let safeComment = sanitizeComment(comment)

        // Public key blob: string "ssh-ed25519" + string Q
        var publicBlob = SSHWireWriter()
        publicBlob.writeString("ssh-ed25519")
        publicBlob.writeString(publicKey)

        // Private section (unencrypted)
        var privateSection = SSHWireWriter()
        let check = UInt32.random(in: 1...UInt32.max)
        privateSection.writeUInt32(check)
        privateSection.writeUInt32(check)
        privateSection.writeString("ssh-ed25519")
        privateSection.writeString(publicKey)
        privateSection.writeString(seed + publicKey) // 64 bytes: seed || public key
        privateSection.writeString(safeComment)
        // Pad with 1, 2, 3, ... to a multiple of 8 bytes (cipher block size for "none").
        var padValue: UInt8 = 1
        while privateSection.data.count % 8 != 0 {
            privateSection.data.append(padValue)
            padValue &+= 1
        }

        // openssh-key-v1 container
        var file = SSHWireWriter()
        file.data.append(contentsOf: Array("openssh-key-v1\0".utf8))
        file.writeString("none")   // ciphername
        file.writeString("none")   // kdfname
        file.writeString("")       // kdfoptions
        file.writeUInt32(1)        // number of keys
        file.writeString(publicBlob.data)
        file.writeString(privateSection.data)

        let base64 = file.data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n\(base64)\n-----END OPENSSH PRIVATE KEY-----\n"
        let publicLine = "ssh-ed25519 \(publicBlob.data.base64EncodedString()) \(safeComment)"
        let digest = SHA256.hash(data: publicBlob.data)
        let fingerprint = "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return GeneratedEd25519Key(privateKeyPEM: pem, publicKeyOpenSSH: publicLine, fingerprint: fingerprint)
    }

    /// Derives the OpenSSH public key line (`ssh-ed25519 AAAA...` or `ssh-rsa AAAA...`)
    /// from an unencrypted private key PEM. Returns `nil` if the key cannot be parsed.
    public static func publicKeyOpenSSH(fromPrivateKeyPEM pem: String, comment: String? = nil) -> String? {
        guard let privateKey = try? OpenSSHPrivateKeyParser.privateKey(fromPEM: pem) else {
            return nil
        }
        let line = String(openSSHPublicKey: privateKey.publicKey)
        if let comment, !comment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return line + " " + sanitizeComment(comment)
        }
        return line
    }

    static func sanitizeComment(_ comment: String) -> String {
        let cleaned = comment
            .components(separatedBy: .newlines)
            .joined(separator: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "sshtunnel@iphone" : cleaned
    }
}

/// Minimal big-endian writer for SSH wire format (`uint32`, `string`).
struct SSHWireWriter {
    var data = Data()

    mutating func writeUInt32(_ value: UInt32) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    mutating func writeString(_ bytes: [UInt8]) {
        writeUInt32(UInt32(bytes.count))
        data.append(contentsOf: bytes)
    }

    mutating func writeString(_ text: String) {
        writeString(Array(text.utf8))
    }

    mutating func writeString(_ data: Data) {
        writeString(Array(data))
    }
}

import Foundation
import Crypto
import NIOSSH

/// A freshly generated Ed25519 key pair in OpenSSH formats.
public struct GeneratedEd25519Key: Sendable, Equatable {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` — same format as `~/.ssh/id_ed25519`.
    /// Encrypted with AES-256-CTR + bcrypt when a passphrase was supplied.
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

    /// Generates a new unencrypted Ed25519 key pair.
    public static func generateEd25519(comment: String = "sshtunnel@iphone") -> GeneratedEd25519Key {
        do {
            return try buildEd25519(comment: comment, passphrase: nil, rounds: 16)
        } catch {
            // Cannot happen without a passphrase.
            fatalError("Failed to generate unencrypted Ed25519 key: \(error)")
        }
    }

    /// Generates a new Ed25519 key pair. When `passphrase` is non-empty the private
    /// key is encrypted in OpenSSH format with AES-256-CTR and the bcrypt KDF
    /// (the same defaults as `ssh-keygen -t ed25519 -N <passphrase>`).
    public static func generateEd25519(
        comment: String,
        passphrase: String?,
        rounds: UInt32 = 16
    ) throws -> GeneratedEd25519Key {
        try buildEd25519(comment: comment, passphrase: passphrase, rounds: rounds)
    }

    private static func buildEd25519(comment: String, passphrase: String?, rounds: UInt32) throws -> GeneratedEd25519Key {
        let privateKey = Curve25519.Signing.PrivateKey()
        let seed = Array(privateKey.rawRepresentation)
        let publicKey = Array(privateKey.publicKey.rawRepresentation)
        let safeComment = sanitizeComment(comment)

        // Public key blob: string "ssh-ed25519" + string Q
        var publicBlob = SSHWireWriter()
        publicBlob.writeString("ssh-ed25519")
        publicBlob.writeString(publicKey)

        // Private section (before optional encryption)
        var privateSection = SSHWireWriter()
        let check = UInt32.random(in: 1...UInt32.max)
        privateSection.writeUInt32(check)
        privateSection.writeUInt32(check)
        privateSection.writeString("ssh-ed25519")
        privateSection.writeString(publicKey)
        privateSection.writeString(seed + publicKey) // 64 bytes: seed || public key
        privateSection.writeString(safeComment)

        let cipherName: String
        let kdfName: String
        let kdfOptions: SSHWireWriter
        let storedPrivate: [UInt8]
        let blockSize: Int

        let effectivePassphrase = passphrase ?? ""
        if effectivePassphrase.isEmpty {
            cipherName = "none"
            kdfName = "none"
            kdfOptions = SSHWireWriter()
            blockSize = 8
            storedPrivate = pad(privateSection.data, to: blockSize)
        } else {
            cipherName = "aes256-ctr"
            kdfName = "bcrypt"
            blockSize = 16
            // Random 16-byte salt
            let salt = (0..<16).map { _ in UInt8.random(in: 0...255) }
            let effectiveRounds = max(rounds, 1)
            var options = SSHWireWriter()
            options.writeString(salt)
            options.writeUInt32(effectiveRounds)
            kdfOptions = options

            let material = try BcryptKDF.derive(
                passphrase: effectivePassphrase,
                salt: salt,
                rounds: effectiveRounds,
                keyLength: 48
            )
            let key = Array(material.prefix(32))
            let iv = Array(material.suffix(16))
            guard let cipher = OpenSSHKeyCipher.named(cipherName) else {
                throw BcryptKDFError.failed
            }
            let padded = pad(privateSection.data, to: blockSize)
            guard let encrypted = cipher.encrypt(padded, key: key, iv: iv) else {
                throw BcryptKDFError.failed
            }
            storedPrivate = encrypted
        }

        // openssh-key-v1 container
        var file = SSHWireWriter()
        file.data.append(contentsOf: Array("openssh-key-v1\0".utf8))
        file.writeString(cipherName)
        file.writeString(kdfName)
        file.writeString(kdfOptions.data)
        file.writeUInt32(1)        // number of keys
        file.writeString(publicBlob.data)
        file.writeString(Data(storedPrivate))

        let base64 = file.data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n\(base64)\n-----END OPENSSH PRIVATE KEY-----\n"
        let publicLine = "ssh-ed25519 \(publicBlob.data.base64EncodedString()) \(safeComment)"
        let digest = SHA256.hash(data: publicBlob.data)
        let fingerprint = "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        return GeneratedEd25519Key(privateKeyPEM: pem, publicKeyOpenSSH: publicLine, fingerprint: fingerprint)
    }

    /// Pads with 1, 2, 3, ... to a multiple of `blockSize` (OpenSSH private key padding).
    private static func pad(_ data: Data, to blockSize: Int) -> [UInt8] {
        var bytes = Array(data)
        var value: UInt8 = 1
        while bytes.count % blockSize != 0 {
            bytes.append(value)
            value &+= 1
        }
        return bytes
    }

    /// Derives the OpenSSH public key line (`ssh-ed25519 AAAA...` or `ssh-rsa AAAA...`)
    /// from a private key PEM. Pass the passphrase for encrypted keys; returns `nil`
    /// when the key cannot be parsed (missing/wrong passphrase, unsupported format...).
    public static func publicKeyOpenSSH(
        fromPrivateKeyPEM pem: String,
        passphrase: String? = nil,
        comment: String? = nil
    ) -> String? {
        guard let privateKey = try? OpenSSHPrivateKeyParser.privateKey(fromPEM: pem, passphrase: passphrase) else {
            return nil
        }
        let line = String(openSSHPublicKey: privateKey.publicKey)
        if let comment, !comment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return line + " " + sanitizeComment(comment)
        }
        return line
    }

    /// Whether the PEM is a passphrase-protected private key.
    public static func isEncryptedPrivateKey(_ pem: String) -> Bool {
        OpenSSHPrivateKeyParser.summary(ofPEM: pem)?.isEncrypted ?? false
    }

    /// Whether the PEM is a private key format this app can unlock (with or without passphrase).
    public static func isSupportedPrivateKeyPEM(_ pem: String) -> Bool {
        OpenSSHPrivateKeyParser.summary(ofPEM: pem)?.supported ?? false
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

    static func string(_ bytes: [UInt8]) -> SSHWireWriter {
        var writer = SSHWireWriter()
        writer.writeString(bytes)
        return writer
    }
}

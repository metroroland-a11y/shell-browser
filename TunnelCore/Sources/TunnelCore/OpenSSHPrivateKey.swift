import Foundation
import Crypto
import NIOSSH

/// Minimal parser for unencrypted SSH private keys.
///
/// Supported:
///  * OpenSSH private key format (`-----BEGIN OPENSSH PRIVATE KEY-----`) holding one
///    Ed25519 or RSA key, without a passphrase.
///  * PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) and PKCS#8 (`-----BEGIN PRIVATE KEY-----`)
///    unencrypted RSA keys (handled by swift-nio-ssh's fork).
///
/// Encrypted keys are intentionally rejected with a helpful message: doing passphrase
/// KDFs by hand is out of scope, and asking the user to strip the passphrase with
/// `ssh-keygen -p -f <file>` (or use password auth) keeps the code small and auditable.
public enum OpenSSHPrivateKeyParser {

    public static func privateKey(fromPEM pem: String) throws -> NIOSSHPrivateKey {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw TunnelError.unsupportedPrivateKey("私鑰內容係空")
        }

        if trimmed.contains("-----BEGIN RSA PRIVATE KEY-----") || trimmed.contains("-----BEGIN PRIVATE KEY-----") {
            if trimmed.contains("ENCRYPTED") || trimmed.contains("Proc-Type: 4,ENCRYPTED") {
                throw TunnelError.unsupportedPrivateKey("呢個 PEM 私鑰有 passphrase 保護。請先執行 `ssh-keygen -p -f <私鑰檔>` 移除 passphrase，或者改用密碼登入。")
            }
            do {
                return try NIOSSHPrivateKey(rsaPEMRepresentation: trimmed)
            } catch {
                throw TunnelError.unsupportedPrivateKey("只支援無 passphrase 嘅 RSA PEM（PKCS#1/PKCS#8）或 OpenSSH 格式私鑰。解析失敗：\(error)")
            }
        }

        guard let body = pemBody(trimmed, label: "OPENSSH PRIVATE KEY") else {
            throw TunnelError.unsupportedPrivateKey("唔認得私鑰格式。請貼上 `~/.ssh/id_ed25519`（OpenSSH 格式）或 RSA PEM 私鑰全文。")
        }
        guard let data = Data(base64Encoded: body, options: .ignoreUnknownCharacters) else {
            throw TunnelError.unsupportedPrivateKey("私鑰 base64 解碼失敗")
        }

        var reader = WireReader(Array(data))
        let magic = Array("openssh-key-v1\0".utf8)
        guard let fileMagic = reader.readBytes(magic.count), fileMagic == magic else {
            throw TunnelError.unsupportedPrivateKey("唔係 OpenSSH private key 格式")
        }

        let cipherName = try reader.readStringText()
        let kdfName = try reader.readStringText()
        _ = try reader.readString() // kdfoptions
        let numberOfKeys = try reader.readUInt32()
        guard numberOfKeys == 1 else {
            throw TunnelError.unsupportedPrivateKey("私鑰檔內有 \(numberOfKeys) 條金鑰，只支援單一金鑰")
        }
        guard cipherName == "none", kdfName == "none" else {
            throw TunnelError.unsupportedPrivateKey("呢個私鑰有 passphrase 保護（cipher: \(cipherName)）。請先執行 `ssh-keygen -p -f <私鑰檔>` 移除 passphrase，或者改用密碼登入。")
        }
        _ = try reader.readString() // public key blob, redundant
        let privateBlob = try reader.readString()

        var blob = WireReader(privateBlob)
        let check1 = try blob.readUInt32()
        let check2 = try blob.readUInt32()
        guard check1 == check2 else {
            throw TunnelError.unsupportedPrivateKey("私鑰檢查碼唔一致（可能係 wrong passphrase 或檔案損壞）")
        }
        let keyType = try blob.readStringText()

        switch keyType {
        case "ssh-ed25519":
            let publicKey = try blob.readString()
            let privateKey = try blob.readString()
            guard publicKey.count == 32, privateKey.count >= 64 else {
                throw TunnelError.unsupportedPrivateKey("Ed25519 私鑰長度不正確")
            }
            let seed = Data(privateKey.prefix(32))
            do {
                let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                return NIOSSHPrivateKey(ed25519Key: signingKey)
            } catch {
                throw TunnelError.unsupportedPrivateKey("Ed25519 私鑰解析失敗：\(error)")
            }

        case "ssh-rsa":
            let n = try blob.readMPInt()
            let e = try blob.readMPInt()
            let d = try blob.readMPInt()
            _ = try blob.readMPInt() // iqmp (recomputed by Crypto)
            let p = try blob.readMPInt()
            let q = try blob.readMPInt()
            do {
                return try NIOSSHPrivateKey(
                    rsaModulus: n,
                    publicExponent: e,
                    privateExponent: d,
                    prime1: p,
                    prime2: q
                )
            } catch {
                throw TunnelError.unsupportedPrivateKey("RSA 私鑰解析失敗（需要 >= 2048 bit）：\(error)")
            }

        default:
            throw TunnelError.unsupportedPrivateKey("唔支援嘅金鑰類型：\(keyType)（支援 ssh-ed25519 及 ssh-rsa）")
        }
    }

    /// Extracts and joins the base64 body between a PEM header/footer.
    public static func pemBody(_ pem: String, label: String) -> String? {
        let begin = "-----BEGIN \(label)-----"
        let end = "-----END \(label)-----"
        guard let beginRange = pem.range(of: begin), let endRange = pem.range(of: end), beginRange.upperBound <= endRange.lowerBound else {
            return nil
        }
        let body = pem[beginRange.upperBound..<endRange.lowerBound]
        let joined = body.components(separatedBy: .newlines).joined()
        return joined.isEmpty ? nil : joined
    }
}

/// Tiny big-endian reader for SSH wire format (`uint32`, `string`, `mpint`).
struct WireReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    var remaining: Int { bytes.count - offset }

    mutating func readBytes(_ count: Int) -> [UInt8]? {
        guard count >= 0, remaining >= count else { return nil }
        let slice = Array(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    mutating func readUInt32() throws -> UInt32 {
        guard let raw = readBytes(4) else {
            throw TunnelError.unsupportedPrivateKey("私鑰資料唔完整")
        }
        return (UInt32(raw[0]) << 24) | (UInt32(raw[1]) << 16) | (UInt32(raw[2]) << 8) | UInt32(raw[3])
    }

    mutating func readString() throws -> [UInt8] {
        let length = Int(try readUInt32())
        guard let raw = readBytes(length) else {
            throw TunnelError.unsupportedPrivateKey("私鑰資料唔完整")
        }
        return raw
    }

    mutating func readStringText() throws -> String {
        let raw = try readString()
        return String(decoding: raw, as: UTF8.self)
    }

    /// Reads an SSH `mpint` as unsigned big-endian bytes (leading zero padding removed).
    mutating func readMPInt() throws -> [UInt8] {
        var raw = try readString()
        while raw.first == 0 {
            raw.removeFirst()
        }
        return raw
    }
}

import Foundation
import Crypto
import NIOSSH

/// Summary of an SSH private key container, used by the UI without needing the
/// passphrase (e.g. to tell whether to show a passphrase field).
public struct OpenSSHPrivateKeySummary: Sendable, Equatable {
    public let isEncrypted: Bool
    public let cipherName: String
    public let kdfName: String
    public let supported: Bool
    public let unsupportedReason: String?
    public let keyType: String?

    public init(isEncrypted: Bool, cipherName: String, kdfName: String, supported: Bool, unsupportedReason: String?, keyType: String?) {
        self.isEncrypted = isEncrypted
        self.cipherName = cipherName
        self.kdfName = kdfName
        self.supported = supported
        self.unsupportedReason = unsupportedReason
        self.keyType = keyType
    }
}

/// Parser for SSH private keys.
///
/// Supported:
///  * OpenSSH `openssh-key-v1` private keys holding one Ed25519 or RSA key, either
///    unencrypted (`ciphername == none`) or passphrase-protected with bcrypt KDF and
///    AES-CTR / AES-CBC (`aes128/192/256-ctr`, `aes128/192/256-cbc`).
///  * Unencrypted PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) / PKCS#8
///    (`-----BEGIN PRIVATE KEY-----`) RSA keys.
public enum OpenSSHPrivateKeyParser {

    struct Container {
        let cipherName: String
        let kdfName: String
        let kdfOptions: [UInt8]
        let publicKeyBlob: [UInt8]
        let privateSection: [UInt8]
    }

    /// Parses the outer `openssh-key-v1` container without decrypting it.
    static func parseContainer(_ trimmedPEM: String) throws -> Container {
        guard let body = pemBody(trimmedPEM, label: "OPENSSH PRIVATE KEY") else {
            throw TunnelError.unsupportedPrivateKey("唔認得私鑰格式。請貼上 ~/.ssh/id_ed25519（OpenSSH 格式）或 RSA PEM 私鑰全文。")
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
        let kdfOptions = try reader.readString()
        let numberOfKeys = try reader.readUInt32()
        guard numberOfKeys == 1 else {
            throw TunnelError.unsupportedPrivateKey("私鑰檔內有 \(numberOfKeys) 條金鑰，只支援單一金鑰")
        }
        let publicKeyBlob = try reader.readString()
        let privateSection = try reader.readString()
        return Container(
            cipherName: cipherName,
            kdfName: kdfName,
            kdfOptions: kdfOptions,
            publicKeyBlob: publicKeyBlob,
            privateSection: privateSection
        )
    }

    /// Non-throwing inspection of a PEM string (OpenSSH or RSA PEM).
    public static func summary(ofPEM pem: String) -> OpenSSHPrivateKeySummary? {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.contains("-----BEGIN RSA PRIVATE KEY-----") || trimmed.contains("-----BEGIN PRIVATE KEY-----") {
            let encrypted = trimmed.contains("ENCRYPTED") || trimmed.contains("Proc-Type: 4,ENCRYPTED")
            return OpenSSHPrivateKeySummary(
                isEncrypted: encrypted,
                cipherName: encrypted ? "pem-encrypted" : "none",
                kdfName: "none",
                supported: !encrypted,
                unsupportedReason: encrypted ? "呢種加密 PEM（PKCS#1/PKCS#8）未支援；請用 OpenSSH 格式私鑰或先移除 passphrase。" : nil,
                keyType: "ssh-rsa"
            )
        }

        guard let container = try? parseContainer(trimmed) else { return nil }
        var publicReader = WireReader(container.publicKeyBlob)
        let keyType = try? publicReader.readStringText()

        if container.cipherName == "none" && container.kdfName == "none" {
            return OpenSSHPrivateKeySummary(
                isEncrypted: false,
                cipherName: "none",
                kdfName: "none",
                supported: true,
                unsupportedReason: nil,
                keyType: keyType
            )
        }

        let cipherSupported = OpenSSHKeyCipher.named(container.cipherName) != nil
        let kdfSupported = container.kdfName == "bcrypt"
        var reason: String?
        if !cipherSupported {
            reason = "唔支援嘅私鑰加密演算法：\(container.cipherName)（支援 aes128/192/256-ctr 及 aes128/192/256-cbc）"
        } else if !kdfSupported {
            reason = "唔支援嘅 KDF：\(container.kdfName)（只支援 bcrypt）"
        }
        return OpenSSHPrivateKeySummary(
            isEncrypted: true,
            cipherName: container.cipherName,
            kdfName: container.kdfName,
            supported: cipherSupported && kdfSupported,
            unsupportedReason: reason,
            keyType: keyType
        )
    }

    public static func privateKey(fromPEM pem: String, passphrase: String? = nil) throws -> NIOSSHPrivateKey {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw TunnelError.unsupportedPrivateKey("私鑰內容係空")
        }

        if trimmed.contains("-----BEGIN RSA PRIVATE KEY-----") || trimmed.contains("-----BEGIN PRIVATE KEY-----") {
            if trimmed.contains("ENCRYPTED") || trimmed.contains("Proc-Type: 4,ENCRYPTED") {
                throw TunnelError.unsupportedPrivateKey("呢種加密 PEM（PKCS#1/PKCS#8）未支援。請用 OpenSSH 格式私鑰（ssh-keygen -p -m OPENSSH -f 私鑰檔 可轉換），或者用密碼登入。")
            }
            do {
                return try NIOSSHPrivateKey(rsaPEMRepresentation: trimmed)
            } catch {
                throw TunnelError.unsupportedPrivateKey("只支援無 passphrase 嘅 RSA PEM（PKCS#1/PKCS#8）或 OpenSSH 格式私鑰。解析失敗：\(error)")
            }
        }

        let container = try parseContainer(trimmed)
        let privateSectionPlain: [UInt8]
        let wasEncrypted: Bool

        if container.cipherName == "none" && container.kdfName == "none" {
            privateSectionPlain = container.privateSection
            wasEncrypted = false
        } else {
            wasEncrypted = true
            guard let cipher = OpenSSHKeyCipher.named(container.cipherName) else {
                throw TunnelError.unsupportedPrivateKey("唔支援嘅私鑰加密演算法：\(container.cipherName)（支援 aes128/192/256-ctr 及 aes128/192/256-cbc）")
            }
            guard container.kdfName == "bcrypt" else {
                throw TunnelError.unsupportedPrivateKey("唔支援嘅私鑰 KDF：\(container.kdfName)（只支援 bcrypt）")
            }
            var optionsReader = WireReader(container.kdfOptions)
            let salt = try optionsReader.readString()
            let rounds = try optionsReader.readUInt32()
            guard let passphrase, !passphrase.isEmpty else {
                throw TunnelError.passphraseRequired
            }
            let material: [UInt8]
            do {
                material = try BcryptKDF.derive(
                    passphrase: passphrase,
                    salt: salt,
                    rounds: rounds,
                    keyLength: cipher.keyLength + cipher.ivLength
                )
            } catch {
                throw TunnelError.unsupportedPrivateKey("passphrase 金鑰衍生失敗：\(error.localizedDescription)")
            }
            let key = Array(material.prefix(cipher.keyLength))
            let iv = Array(material.suffix(cipher.ivLength))
            guard let decrypted = cipher.decrypt(container.privateSection, key: key, iv: iv) else {
                throw TunnelError.unsupportedPrivateKey("私鑰解密失敗（cipher: \(container.cipherName)）")
            }
            privateSectionPlain = decrypted
        }

        var blob = WireReader(privateSectionPlain)
        let check1 = try blob.readUInt32()
        let check2 = try blob.readUInt32()
        guard check1 == check2 else {
            if wasEncrypted {
                throw TunnelError.passphraseIncorrect
            }
            throw TunnelError.unsupportedPrivateKey("私鑰檢查碼唔一致（檔案可能損壞）")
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

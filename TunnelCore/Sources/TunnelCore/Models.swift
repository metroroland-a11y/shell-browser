import Foundation
import Crypto
import NIOSSH

/// Description of an SSH server's host key. Persisted by the app so that later
/// connections can detect a changed (possibly MITM) host key.
public struct HostKey: Codable, Equatable, Hashable, Sendable {
    /// e.g. `ssh-ed25519`
    public var algorithm: String
    /// OpenSSH-style SHA-256 fingerprint, e.g. `SHA256:abc...`
    public var fingerprint: String
    /// Full public key line, e.g. `ssh-ed25519 AAAAC3Nza...`
    public var openSSHKey: String

    public init(algorithm: String, fingerprint: String, openSSHKey: String) {
        self.algorithm = algorithm
        self.fingerprint = fingerprint
        self.openSSHKey = openSSHKey
    }

    /// Builds the description from a host key received during the SSH handshake.
    public init(publicKey: NIOSSHPublicKey) {
        let line = String(openSSHPublicKey: publicKey)
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        let algorithm = parts.first.map(String.init) ?? "unknown"
        let blobBase64 = parts.count > 1 ? String(parts[1]) : ""
        let blob = Data(base64Encoded: blobBase64) ?? Data()
        let digest = SHA256.hash(data: blob)
        let fingerprint = "SHA256:" + Data(digest).base64EncodedString().replacingOccurrences(of: "=", with: "")
        self.init(algorithm: algorithm, fingerprint: fingerprint, openSSHKey: line)
    }
}

/// SSH endpoint (the server we connect to; NOT the internal service).
public struct SSHTarget: Sendable, Equatable {
    public var host: String
    public var port: UInt16
    public var username: String

    public init(host: String, port: UInt16 = 22, username: String) {
        self.host = host
        self.port = port
        self.username = username
    }
}

/// How we authenticate to the SSH server.
public enum SSHCredential: Sendable {
    case password(String)
    /// Unencrypted OpenSSH-format (`BEGIN OPENSSH PRIVATE KEY`) Ed25519 or RSA key,
    /// or an unencrypted PKCS#1/PKCS#8 RSA PEM key.
    case privateKeyPEM(String)
    /// OpenSSH-format key encrypted with a passphrase (bcrypt KDF + AES-CTR/CBC).
    case privateKeyPEMWithPassphrase(pem: String, passphrase: String)
}

/// Information returned after a successful SSH connection.
public struct SSHTunnelInfo: Sendable {
    public var hostKey: HostKey
    public var connectedAt: Date

    public init(hostKey: HostKey, connectedAt: Date) {
        self.hostKey = hostKey
        self.connectedAt = connectedAt
    }
}

/// Which handshake the loopback proxy expects.
public enum ProxyMode: String, Sendable {
    /// HTTP proxy: handles `CONNECT host:port` and absolute-URI plain HTTP requests.
    case http
    /// SOCKS5 proxy: handles the no-authentication CONNECT command.
    case socks5
    /// Picks SOCKS5 when the first byte is 0x05, HTTP otherwise.
    case auto
}

public enum TunnelError: Error, LocalizedError, Sendable {
    case invalidConfiguration(String)
    case unsupportedPrivateKey(String)
    case passphraseRequired
    case passphraseIncorrect
    case unknownHostKey(HostKey)
    case hostKeyMismatch(expected: HostKey, actual: HostKey)
    case authenticationFailed(String)
    case connectionFailed(String)
    case notConnected
    case channelOpenFailed(String)
    case proxyError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let message):
            return "設定錯誤：\(message)"
        case .unsupportedPrivateKey(let message):
            return "私鑰無法使用：\(message)"
        case .passphraseRequired:
            return "呢個私鑰受 passphrase 保護：請喺伺服器設定嘅「私鑰 Passphrase」欄輸入 passphrase。"
        case .passphraseIncorrect:
            return "私鑰 passphrase 唔正確。"
        case .unknownHostKey(let key):
            return "首次連線到這部伺服器（\(key.algorithm)，指紋 \(key.fingerprint)）。請確認指紋後再信任。"
        case .hostKeyMismatch(let expected, let actual):
            return "伺服器主機金鑰已改變！先前紀錄：\(expected.fingerprint)，今次收到：\(actual.fingerprint)。可能係伺服器重裝，或者有人中間人攻擊。"
        case .authenticationFailed(let message):
            return "SSH 認證失敗：\(message)"
        case .connectionFailed(let message):
            return "SSH 連線失敗：\(message)"
        case .notConnected:
            return "SSH tunnel 未連線"
        case .channelOpenFailed(let message):
            return "無法透過 SSH 開啟通道：\(message)"
        case .proxyError(let message):
            return "本地 proxy 錯誤：\(message)"
        }
    }
}

extension Error {
    /// A short, user-presentable description that does not dump huge payloads.
    public func tunnelDescription() -> String {
        if let tunnelError = self as? TunnelError {
            return tunnelError.errorDescription ?? String(describing: tunnelError)
        }
        if let localized = self as? LocalizedError, let description = localized.errorDescription {
            return description
        }
        return String(describing: self)
    }
}

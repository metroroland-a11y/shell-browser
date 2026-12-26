import Foundation
import Security
import CryptoKit
import SwiftUI

struct CertificatePrompt: Identifiable {
    let id = UUID()
    let host: String
    let fingerprint: String
    let subject: String
    let isNew: Bool
}

struct HTTPAuthPrompt: Identifiable {
    let id = UUID()
    let host: String
    let realm: String
}

enum CertificateInfo {
    static func leafCertificate(from trust: SecTrust) -> SecCertificate? {
        if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let first = chain.first {
            return first
        }
        return nil
    }

    /// Colon-separated uppercase SHA-256 of the leaf certificate's DER encoding.
    static func fingerprint(of trust: SecTrust) -> String? {
        guard let certificate = leafCertificate(from: trust) else { return nil }
        let data = SecCertificateCopyData(certificate) as Data
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02X", Int($0)) }.joined(separator: ":")
    }

    static func subject(of trust: SecTrust) -> String {
        guard let certificate = leafCertificate(from: trust) else { return "未知" }
        return (SecCertificateCopySubjectSummary(certificate) as String?) ?? "未知"
    }
}

/// Handles TLS certificates the system does not trust (self-signed / private CA)
/// and HTTP Basic/Digest authentication prompts for the in-app browser.
///
/// Trust is per hostname and remembers the exact leaf certificate fingerprint the
/// user explicitly approved. System-trusted certificates bypass this entirely.
@MainActor
final class BrowserAuthModel: ObservableObject {
    @Published var certificatePrompt: CertificatePrompt?
    @Published var httpAuthPrompt: HTTPAuthPrompt?
    @Published private(set) var trustedCertificates: [String: String] = [:]

    private var pendingCertCompletion: ((URLSession.AuthChallengeDisposition, URLCredential?) -> Void)?
    private var pendingTrust: SecTrust?
    private var pendingHTTPAuthCompletion: ((URLSession.AuthChallengeDisposition, URLCredential?) -> Void)?

    private static let storageKey = "sshtunnel.trustedCertFingerprints.v1"

    init() {
        if let stored = UserDefaults.standard.dictionary(forKey: Self.storageKey) as? [String: String] {
            trustedCertificates = stored
        }
    }

    func isTrusted(host: String, fingerprint: String) -> Bool {
        trustedCertificates[host.lowercased()] == fingerprint
    }

    func trustedFingerprint(for host: String) -> String? {
        trustedCertificates[host.lowercased()]
    }

    func promptForCertificate(
        host: String,
        trust: SecTrust,
        fingerprint: String,
        subject: String,
        completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // If a previous prompt was never answered, cancel it cleanly.
        if let old = pendingCertCompletion {
            old(.cancelAuthenticationChallenge, nil)
        }
        pendingCertCompletion = completion
        pendingTrust = trust
        certificatePrompt = CertificatePrompt(
            host: host,
            fingerprint: fingerprint,
            subject: subject,
            isNew: trustedCertificates[host.lowercased()] == nil
        )
    }

    func respondToCertificate(trust: Bool) {
        guard let prompt = certificatePrompt, let completion = pendingCertCompletion else {
            clearCertificatePrompt()
            return
        }
        var credential: URLCredential?
        if trust, let pendingTrust {
            credential = URLCredential(trust: pendingTrust)
            trustedCertificates[prompt.host.lowercased()] = prompt.fingerprint
            UserDefaults.standard.set(trustedCertificates, forKey: Self.storageKey)
        }
        clearCertificatePrompt()
        completion(trust ? .useCredential : .cancelAuthenticationChallenge, credential)
    }

    private func clearCertificatePrompt() {
        certificatePrompt = nil
        pendingCertCompletion = nil
        pendingTrust = nil
    }

    func resetTrustedCertificates() {
        trustedCertificates = [:]
        UserDefaults.standard.removeObject(forKey: Self.storageKey)
    }

    /// Cancels any pending TLS/HTTP-auth challenge (e.g. when the tunnel goes away).
    func cancelPendingPrompts() {
        if let completion = pendingCertCompletion {
            clearCertificatePrompt()
            completion(.cancelAuthenticationChallenge, nil)
        }
        if let completion = pendingHTTPAuthCompletion {
            pendingHTTPAuthCompletion = nil
            httpAuthPrompt = nil
            completion(.cancelAuthenticationChallenge, nil)
        }
    }

    func promptForHTTPAuth(
        host: String,
        realm: String,
        completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if let old = pendingHTTPAuthCompletion {
            old(.cancelAuthenticationChallenge, nil)
        }
        pendingHTTPAuthCompletion = completion
        httpAuthPrompt = HTTPAuthPrompt(host: host, realm: realm)
    }

    func respondToHTTPAuth(username: String, password: String) {
        guard let completion = pendingHTTPAuthCompletion else {
            httpAuthPrompt = nil
            return
        }
        pendingHTTPAuthCompletion = nil
        httpAuthPrompt = nil
        let credential = URLCredential(user: username, password: password, persistence: .forSession)
        completion(.useCredential, credential)
    }

    func cancelHTTPAuth() {
        let completion = pendingHTTPAuthCompletion
        pendingHTTPAuthCompletion = nil
        httpAuthPrompt = nil
        completion?(.cancelAuthenticationChallenge, nil)
    }
}

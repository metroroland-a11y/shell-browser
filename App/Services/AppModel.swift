import Foundation
import SwiftUI
import Combine
import TunnelCore

enum ConnectionPhase: Equatable {
    case disconnected
    case connecting
    case connected(proxyPort: UInt16, since: Date)
}

struct PendingHostKey: Identifiable {
    let id = UUID()
    let profileID: UUID
    let profileName: String
    let discovered: HostKey
    let previous: HostKey?

    var isUpdate: Bool { previous != nil }
}

/// A private key received from another app (AirDrop / "Open in SSH Tunnel" / Files).
struct ImportedKey: Identifiable {
    let id = UUID()
    let pem: String
    let filename: String
}

/// App-wide state: saved SSH profiles, the active tunnel session, and UI prompts.
@MainActor
final class AppModel: ObservableObject {
    @Published var profiles: [TunnelProfile] = [] {
        didSet { persistProfiles() }
    }
    @Published var selectedTab: AppTab = .tunnels
    @Published var phase: ConnectionPhase = .disconnected
    @Published var activeProfileID: UUID?
    @Published var pendingHostKey: PendingHostKey?
    @Published var importedKey: ImportedKey?
    @Published var lastError: String?
    @Published var logLines: [String] = []

    var browserAuth = BrowserAuthModel()

    private var session: TunnelSession?
    /// Incremented whenever a connection attempt is superseded (disconnect, new connect,
    /// backgrounding) so stale async results can be discarded safely.
    private var generation = 0
    private var autoReconnectProfileID: UUID?

    private static let profilesKey = "sshtunnel.profiles.v1"
    private var cancellables = Set<AnyCancellable>()

    init() {
        loadProfiles()
        // Re-publish the nested auth model's changes so views observing AppModel
        // (for example the certificate/HTTP-auth sheets) update when prompts appear.
        browserAuth.objectWillChange
            .sink { [weak self] _ in
                self?.objectWillChange.send()
            }
            .store(in: &cancellables)
    }

    // MARK: Derived state

    var activeProfile: TunnelProfile? {
        guard let activeProfileID else { return nil }
        return profiles.first(where: { $0.id == activeProfileID })
    }

    var connectedProxyPort: UInt16? {
        if case .connected(let port, _) = phase { return port }
        return nil
    }

    var isBusy: Bool {
        switch phase {
        case .connecting, .connected: return true
        case .disconnected: return false
        }
    }

    // MARK: Profile / secret storage

    func secret(for profileID: UUID) -> String? {
        KeychainStore.read(account: profileID.uuidString)
    }

    private func passphraseAccount(_ profileID: UUID) -> String {
        profileID.uuidString + ".passphrase"
    }

    func passphrase(for profileID: UUID) -> String? {
        KeychainStore.read(account: passphraseAccount(profileID))
    }

    func saveProfile(_ profile: TunnelProfile, secret: String, passphrase: String = "") throws {
        var updated = profile
        updated.updatedAt = Date()
        if !secret.isEmpty {
            try KeychainStore.save(secret, account: updated.id.uuidString)
        }
        if passphrase.isEmpty {
            KeychainStore.delete(account: passphraseAccount(updated.id))
        } else {
            try KeychainStore.save(passphrase, account: passphraseAccount(updated.id))
        }
        if let index = profiles.firstIndex(where: { $0.id == updated.id }) {
            profiles[index] = updated
        } else {
            profiles.append(updated)
        }
    }

    func deleteProfile(_ profile: TunnelProfile) {
        if activeProfileID == profile.id {
            disconnect()
        }
        KeychainStore.delete(account: profile.id.uuidString)
        KeychainStore.delete(account: passphraseAccount(profile.id))
        profiles.removeAll { $0.id == profile.id }
        if let id = autoReconnectProfileID, id == profile.id {
            autoReconnectProfileID = nil
        }
    }

    private func persistProfiles() {
        if let data = try? JSONEncoder().encode(profiles) {
            UserDefaults.standard.set(data, forKey: Self.profilesKey)
        }
    }

    private func loadProfiles() {
        guard let data = UserDefaults.standard.data(forKey: Self.profilesKey),
              let decoded = try? JSONDecoder().decode([TunnelProfile].self, from: data) else {
            return
        }
        profiles = decoded
    }

    // MARK: Connecting

    /// Starts an SSH connection for `profileID` and launches the loopback proxy on success.
    ///
    /// - Parameter confirmedHostKey: Set only after the user explicitly confirmed a new or
    ///   changed host key in the host-key sheet. Otherwise the stored profile key is used.
    func connect(profileID: UUID, confirmedHostKey: HostKey? = nil) {
        guard let profile = profiles.first(where: { $0.id == profileID }) else { return }

        let host = profile.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let username = profile.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !username.isEmpty, profile.port > 0 else {
            lastError = "伺服器設定不完整：請填寫 SSH 伺服器地址、port 同使用者名稱。"
            return
        }
        guard let storedSecret = secret(for: profileID), !storedSecret.isEmpty else {
            lastError = "搵唔到已儲存嘅密碼／私鑰，請編輯伺服器重新輸入。"
            return
        }

        // Supersede any previous attempt/session.
        generation += 1
        let currentGeneration = generation
        if let old = session {
            session = nil
            Task { await old.stop() }
        }
        pendingHostKey = nil
        lastError = nil
        logLines.removeAll()
        activeProfileID = profileID
        phase = .connecting

        let credential: SSHCredential
        if profile.authMethod == .password {
            credential = .password(storedSecret)
        } else if let keyPassphrase = passphrase(for: profileID), !keyPassphrase.isEmpty {
            credential = .privateKeyPEMWithPassphrase(pem: storedSecret, passphrase: keyPassphrase)
        } else {
            credential = .privateKeyPEM(storedSecret)
        }
        let target = SSHTarget(host: host, port: profile.port, username: username)
        let expectedHostKey = confirmedHostKey ?? profile.hostKey
        let aliases = profile.aliasMap
        let newSession = TunnelSession(target: target, credential: credential)
        session = newSession

        Task { [weak self] in
            do {
                let port = try await newSession.start(
                    expectedHostKey: expectedHostKey,
                    proxyMode: .http,
                    aliases: aliases,
                    log: { message in
                        Task { @MainActor [weak self] in
                            self?.appendLog(message)
                        }
                    }
                )
                guard let self else {
                    await newSession.stop()
                    return
                }
                guard self.generation == currentGeneration else {
                    await newSession.stop()
                    return
                }
                if let confirmedHostKey,
                   let index = self.profiles.firstIndex(where: { $0.id == profileID }) {
                    self.profiles[index].hostKey = confirmedHostKey
                    self.profiles[index].updatedAt = Date()
                }
                self.phase = .connected(proxyPort: port, since: Date())
                self.appendLog("SSH 已連線；本地 proxy 127.0.0.1:\(port)")
            } catch {
                guard let self, self.generation == currentGeneration else { return }
                if self.session === newSession {
                    self.session = nil
                }
                self.phase = .disconnected

                if let tunnelError = error as? TunnelError {
                    switch tunnelError {
                    case .unknownHostKey(let key):
                        self.pendingHostKey = PendingHostKey(
                            profileID: profileID,
                            profileName: profile.displayName,
                            discovered: key,
                            previous: nil
                        )
                        return
                    case .hostKeyMismatch(let expected, let actual):
                        self.pendingHostKey = PendingHostKey(
                            profileID: profileID,
                            profileName: profile.displayName,
                            discovered: actual,
                            previous: expected
                        )
                        return
                    default:
                        break
                    }
                }
                self.lastError = error.tunnelDescription()
                self.appendLog("連線失敗：\(error.tunnelDescription())")
            }
        }
    }

    /// User pressed "信任並連線" in the host key sheet.
    func confirmPendingHostKey() {
        guard let pending = pendingHostKey else { return }
        pendingHostKey = nil
        if let index = profiles.firstIndex(where: { $0.id == pending.profileID }) {
            profiles[index].hostKey = pending.discovered
            profiles[index].updatedAt = Date()
        }
        connect(profileID: pending.profileID, confirmedHostKey: pending.discovered)
    }

    func cancelPendingHostKey() {
        pendingHostKey = nil
        if phase == .disconnected {
            activeProfileID = nil
        }
    }

    /// Manual disconnect (also clears the auto-reconnect marker).
    func disconnect() {
        generation += 1
        autoReconnectProfileID = nil
        phase = .disconnected
        pendingHostKey = nil
        browserAuth.cancelPendingPrompts()
        activeProfileID = nil
        let old = session
        session = nil
        if let old {
            Task { await old.stop() }
        }
    }

    // MARK: App lifecycle

    /// The app cannot keep the tunnel alive in the background (no Network Extension),
    /// so tear it down on backgrounding and reconnect automatically when possible.
    func scenePhaseChanged(_ newPhase: ScenePhase) {
        switch newPhase {
        case .background:
            if case .connected = phase, let id = activeProfileID {
                autoReconnectProfileID = id
            } else if case .connecting = phase, let id = activeProfileID {
                autoReconnectProfileID = id
            } else {
                autoReconnectProfileID = nil
            }
            stopSessionForBackground()
        case .active:
            if let id = autoReconnectProfileID {
                autoReconnectProfileID = nil
                if profiles.contains(where: { $0.id == id }) {
                    connect(profileID: id)
                }
            }
        default:
            break
        }
    }

    private func stopSessionForBackground() {
        generation += 1
        let wasActive: Bool
        switch phase {
        case .connected(let port, _):
            appendLog("App 進入背景，已中斷 tunnel（127.0.0.1:\(port)）")
            wasActive = true
        case .connecting:
            appendLog("App 進入背景，已取消連線")
            wasActive = true
        case .disconnected:
            wasActive = false
        }
        phase = .disconnected
        pendingHostKey = nil
        browserAuth.cancelPendingPrompts()
        guard wasActive else { return }
        let old = session
        session = nil
        if let old {
            Task { await old.stop() }
        }
    }

    // MARK: Importing a private key file (AirDrop / Open in SSH Tunnel / Files)

    /// Handles a document opened by the system (for example a private key AirDropped
    /// to "SSH Tunnel"). The file is validated as an unencrypted SSH private key and,
    /// if valid, opens the editor with the key pre-filled as a new server profile.
    func handleIncomingURL(_ url: URL) {
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }

        guard let data = try? Data(contentsOf: url) else {
            lastError = "讀取匯入檔案失敗：\(url.lastPathComponent)"
            return
        }
        guard data.count <= 256 * 1024, let text = String(data: data, encoding: .utf8) else {
            lastError = "匯入失敗：檔案唔係有效嘅文字私鑰。"
            return
        }
        guard OpenSSHKeyGenerator.isSupportedPrivateKeyPEM(text) else {
            lastError = "匯入失敗：檔案唔係有效嘅 SSH 私鑰（支援 OpenSSH Ed25519／RSA，可加密；或無 passphrase 嘅 RSA PEM）。"
            return
        }
        let cleaned = text.trimmingCharacters(in: .whitespacesAndNewlines) + "\n"
        importedKey = ImportedKey(pem: cleaned, filename: url.lastPathComponent)
        appendLog("已匯入私鑰檔案：\(url.lastPathComponent)")
    }

    // MARK: Diagnostics

    func appendLog(_ message: String) {
        let timestamp = Date().formatted(date: .omitted, time: .standard)
        logLines.append("[\(timestamp)] \(message)")
        if logLines.count > 200 {
            logLines.removeFirst(logLines.count - 200)
        }
    }
}

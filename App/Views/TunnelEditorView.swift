import SwiftUI
import UIKit
import UniformTypeIdentifiers
import TunnelCore

/// Add / edit an SSH server profile, its hostname aliases and browser bookmarks.
struct TunnelEditorView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    private let originalProfile: TunnelProfile?

    @State private var draft: TunnelProfile
    @State private var portText: String
    @State private var secret: String = ""
    @State private var didLoadSecret = false
    @State private var showSecret = false
    @State private var validationMessage: String?
    @State private var showingKeyImporter = false
    @State private var showingGenerateConfirm = false
    @State private var shareItem: ShareItem?
    @State private var passphrase: String = ""
    @State private var showPassphrase = false
    @State private var installPassword: String = ""
    @State private var showInstallPassword = false
    @State private var isInstallingKey = false
    @State private var installStatusMessage: String?
    @State private var installStatusIsError = false
    @State private var pendingInstallTrust: InstallTrust?

    // Cached results of parsing/decrypting the private key. Doing this in the view body
    // (including bcrypt_pbkdf for passphrase-protected keys) made every keystroke wait
    // hundreds of milliseconds, so it is computed off the main thread, debounced, and
    // the body only reads these cached values.
    @State private var derivedPublicKey: String?
    @State private var derivedKeyMessage: String?
    @State private var derivedKeyMessageIsWarning = false
    @State private var derivedKeyIsSupported = true
    @State private var derivedInputSignature = ""
    @State private var isGeneratingKey = false
    @State private var keyInfoTask: Task<Void, Never>?

    init(profile: TunnelProfile?, prefilledPrivateKey: String? = nil) {
        self.originalProfile = profile
        var initial = profile ?? TunnelProfile()
        if prefilledPrivateKey != nil {
            initial.authMethod = .privateKey
        }
        _draft = State(initialValue: initial)
        _portText = State(initialValue: String(initial.port))
        _secret = State(initialValue: prefilledPrivateKey ?? "")
        _didLoadSecret = State(initialValue: prefilledPrivateKey != nil)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("基本資料") {
                    TextField("名稱（例如：屋企伺服器）", text: $draft.name)
                    TextField("SSH 伺服器 IP / 域名", text: $draft.host)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    HStack {
                        Text("SSH Port")
                            .foregroundStyle(.secondary)
                        TextField("22", text: $portText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                    }
                    TextField("使用者名稱", text: $draft.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section {
                    Picker("認證方式", selection: $draft.authMethod) {
                        ForEach(AuthMethod.allCases) { method in
                            Text(method.title).tag(method)
                        }
                    }
                    .pickerStyle(.segmented)

                    if draft.authMethod == .password {
                        passwordField
                    } else {
                        privateKeyField
                    }
                } header: {
                    Text("認證")
                } footer: {
                    Text(draft.authMethod == .password
                         ? "密碼只會儲存喺呢部手機嘅 Keychain，唔會上傳。"
                         : "可以喺 App 內產生新 Ed25519 金鑰（複製公鑰去伺服器 ~/.ssh/authorized_keys，私鑰可用 AirDrop 備份），或匯入現有無 passphrase 私鑰（OpenSSH Ed25519/RSA 或 RSA PEM）。")
                }

                hostKeySection

                aliasesSection

                bookmarksSection

                Section {
                    Text("改動伺服器設定、別名或書籤之後，如果連線緊，要重新連線先會套用新設定。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .alert("確認伺服器主機金鑰", isPresented: installTrustBinding) {
                Button("取消", role: .cancel) { pendingInstallTrust = nil }
                Button(pendingInstallTrust?.previous != nil ? "更新並安裝" : "信任並安裝") {
                    confirmInstallTrust()
                }
            } message: {
                Text(installTrustMessage)
            }
            .navigationTitle(originalProfile == nil ? "新增伺服器" : "編輯伺服器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("儲存") { save() }
                        .fontWeight(.semibold)
                }
            }
            .onAppear {
                if !didLoadSecret {
                    didLoadSecret = true
                    if let originalProfile {
                        secret = model.secret(for: originalProfile.id) ?? ""
                        passphrase = model.passphrase(for: originalProfile.id) ?? ""
                    }
                }
                scheduleKeyInfoRefresh(immediate: true)
            }
            .onChange(of: secret) { _, _ in
                scheduleKeyInfoRefresh()
            }
            .onChange(of: passphrase) { _, _ in
                scheduleKeyInfoRefresh()
            }
            .onDisappear {
                keyInfoTask?.cancel()
            }
            .alert("提示", isPresented: validationBinding) {
                Button("好", role: .cancel) { validationMessage = nil }
            } message: {
                Text(validationMessage ?? "")
            }
            .fileImporter(
                isPresented: $showingKeyImporter,
                allowedContentTypes: [.item]
            ) { result in
                handleImportedFile(result)
            }
            .sheet(item: $shareItem) { item in
                ShareSheet(items: [item.url])
            }
            .confirmationDialog(
                "取代現有私鑰？",
                isPresented: $showingGenerateConfirm,
                titleVisibility: .visible
            ) {
                Button("產生新金鑰並取代", role: .destructive) { generateKey() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("目前輸入框入面嘅私鑰會被新金鑰取代；已儲存喺其他伺服器嘅金鑰唔受影響。")
            }
        }
    }

    // MARK: Secret inputs

    @ViewBuilder
    private var passwordField: some View {
        HStack {
            Group {
                if showSecret {
                    TextField("密碼", text: $secret)
                } else {
                    SecureField("密碼", text: $secret)
                }
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()

            Button(showSecret ? "隱藏" : "顯示") {
                showSecret.toggle()
            }
            .buttonStyle(.borderless)
        }
    }

    @ViewBuilder
    private var privateKeyField: some View {
        VStack(alignment: .leading, spacing: 10) {
            TextEditor(text: $secret)
                .font(.system(.caption, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .frame(minHeight: 130)

            HStack(spacing: 6) {
                Group {
                    if showPassphrase {
                        TextField("私鑰 Passphrase（如私鑰有加密）", text: $passphrase)
                    } else {
                        SecureField("私鑰 Passphrase（如私鑰有加密）", text: $passphrase)
                    }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                Button(showPassphrase ? "隱藏" : "顯示") { showPassphrase.toggle() }
                    .buttonStyle(.borderless)
            }
            .font(.footnote)

            Text("想產生有 passphrase 保護嘅新金鑰：先填上面 passphrase 再按「產生新金鑰」。Passphrase 會同私鑰一齊存喺 Keychain。")
                .font(.caption2)
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                Button {
                    if trimmedSecret.isEmpty {
                        generateKey()
                    } else {
                        showingGenerateConfirm = true
                    }
                } label: {
                    HStack(spacing: 4) {
                        if isGeneratingKey {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Label(isGeneratingKey ? "產生緊…" : "產生新金鑰", systemImage: "key.horizontal.fill")
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(isGeneratingKey)

                Button {
                    showingKeyImporter = true
                } label: {
                    Label("由檔案匯入", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    if let pasted = UIPasteboard.general.string {
                        secret = pasted
                    }
                } label: {
                    Label("貼上", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button(role: .destructive) {
                    secret = ""
                } label: {
                    Label("清除", systemImage: "trash")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let message = derivedKeyMessage {
                Text(message)
                    .font(.caption2)
                    .foregroundStyle(derivedKeyMessageIsWarning ? Color.orange : Color.secondary)
            }

            if let publicKey = derivedPublicKey {
                VStack(alignment: .leading, spacing: 6) {
                    Text("公鑰（加入伺服器嘅 ~/.ssh/authorized_keys）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(publicKey)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            HStack(spacing: 8) {
                Button {
                    guard let publicKey = derivedPublicKey else { return }
                    UIPasteboard.general.string = publicKey
                    validationMessage = "已複製公鑰。"
                } label: {
                    Label("複製公鑰", systemImage: "doc.on.doc")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(derivedPublicKey == nil)

                Button {
                    sharePrivateKey()
                } label: {
                    Label("AirDrop／分享私鑰", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!derivedKeyIsSupported || trimmedSecret.isEmpty)
            }

            if derivedPublicKey != nil {
                installPublicKeyBlock
            }
        }
    }

    @ViewBuilder
    private var installPublicKeyBlock: some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            Text("一鍵安裝公鑰到伺服器")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(spacing: 6) {
                Group {
                    if showInstallPassword {
                        TextField("伺服器 SSH 密碼（只今次用）", text: $installPassword)
                    } else {
                        SecureField("伺服器 SSH 密碼（只今次用）", text: $installPassword)
                    }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                Button(showInstallPassword ? "隱藏" : "顯示") { showInstallPassword.toggle() }
                    .buttonStyle(.borderless)
            }
            .font(.footnote)

            Button {
                beginInstall()
            } label: {
                HStack(spacing: 6) {
                    if isInstallingKey {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Label(isInstallingKey ? "安裝緊…" : "安裝公鑰到伺服器", systemImage: "arrow.up.doc.on.clipboard")
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(isInstallingKey || installPassword.isEmpty || draft.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || draft.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            if let installStatusMessage {
                Text(installStatusMessage)
                    .font(.caption)
                    .foregroundStyle(installStatusIsError ? Color.red : Color.green)
            }

            Text("會用上面密碼登入 \(draft.username.isEmpty ? "使用者" : draft.username)@\(draft.host.isEmpty ? "伺服器" : draft.host):\(portText)，自動將公鑰加入 ~/.ssh/authorized_keys。密碼只用於今次安裝，唔會儲存；伺服器要允許密碼登入。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private var trimmedSecret: String {
        secret.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var currentKeyInputSignature: String {
        trimmedSecret + "\u{1F}" + passphrase
    }

    /// Debounced, off-main-thread key parsing/decryption. Never called from `body`.
    @MainActor
    private func scheduleKeyInfoRefresh(immediate: Bool = false) {
        keyInfoTask?.cancel()
        let pem = trimmedSecret
        let pass = passphrase
        let signature = pem + "\u{1F}" + pass
        if pem.isEmpty {
            derivedPublicKey = nil
            derivedKeyMessage = nil
            derivedKeyMessageIsWarning = false
            derivedKeyIsSupported = true
            derivedInputSignature = signature
            return
        }
        keyInfoTask = Task { [pem, pass, signature] in
            if !immediate {
                try? await Task.sleep(nanoseconds: 180_000_000)
            }
            if Task.isCancelled { return }
            let result = await Task.detached(priority: .userInitiated) {
                KeyProbe.evaluate(pem: pem, passphrase: pass)
            }.value
            if Task.isCancelled { return }
            guard currentKeyInputSignature == signature else { return }
            derivedPublicKey = result.publicKey
            derivedKeyMessage = result.message
            derivedKeyMessageIsWarning = result.warning
            derivedKeyIsSupported = result.isSupported
            derivedInputSignature = signature
        }
    }

    @MainActor
    private func generateKey() {
        guard !isGeneratingKey else { return }
        let rawName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let suffix = rawName.isEmpty ? "iphone" : rawName.replacingOccurrences(of: " ", with: "-")
        let comment = "sshtunnel@\(suffix)"
        let pass = passphrase
        isGeneratingKey = true
        Task {
            let result: Result<GeneratedEd25519Key, Error> = await Task.detached(priority: .userInitiated) {
                do {
                    if pass.isEmpty {
                        return .success(OpenSSHKeyGenerator.generateEd25519(comment: comment))
                    }
                    return .success(try OpenSSHKeyGenerator.generateEd25519(comment: comment, passphrase: pass))
                } catch {
                    return .failure(error)
                }
            }.value
            isGeneratingKey = false
            switch result {
            case .success(let generated):
                secret = generated.privateKeyPEM
                installStatusMessage = nil
                validationMessage = pass.isEmpty
                    ? "已產生新 Ed25519 金鑰（無 passphrase，只留喺呢部手機）。\n\n1. 用「安裝公鑰到伺服器」或複製公鑰加入 ~/.ssh/authorized_keys。\n2. 可用「AirDrop／分享私鑰」備份。\n3. 按「儲存」存入 Keychain。"
                    : "已產生受 passphrase 保護嘅新 Ed25519 金鑰（AES-256-CTR + bcrypt）。\n\n1. 用「安裝公鑰到伺服器」或複製公鑰加入 ~/.ssh/authorized_keys。\n2. 可用「AirDrop／分享私鑰」備份加密私鑰。\n3. 按「儲存」將私鑰同 passphrase 存入 Keychain。"
            case .failure(let error):
                validationMessage = "產生金鑰失敗：\(error.localizedDescription)"
            }
        }
    }

    private func sharePrivateKey() {
        guard !trimmedSecret.isEmpty else { return }
        let filename: String
        let keyType = OpenSSHPrivateKeyParser.summary(ofPEM: trimmedSecret)?.keyType
        if keyType == "ssh-ed25519" {
            filename = "id_ed25519"
        } else if keyType == "ssh-rsa" {
            filename = "id_rsa"
        } else {
            filename = "ssh_private_key"
        }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(filename)
        do {
            if FileManager.default.fileExists(atPath: url.path) {
                try FileManager.default.removeItem(at: url)
            }
            try (trimmedSecret + "\n").write(to: url, atomically: true, encoding: .utf8)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            shareItem = ShareItem(url: url)
        } catch {
            validationMessage = "無法準備分享檔案：\(error.localizedDescription)"
        }
    }

    private func handleImportedFile(_ result: Result<URL, Error>) {
        switch result {
        case .failure(let error):
            validationMessage = "匯入失敗：\(error.localizedDescription)"
        case .success(let url):
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            do {
                let data = try Data(contentsOf: url)
                guard data.count <= 256 * 1024, let text = String(data: data, encoding: .utf8) else {
                    validationMessage = "匯入失敗：檔案唔係有效嘅文字私鑰。"
                    return
                }
                guard OpenSSHKeyGenerator.isSupportedPrivateKeyPEM(text) else {
                    validationMessage = "匯入失敗：檔案唔係有效嘅 SSH 私鑰（支援 OpenSSH Ed25519／RSA，可加密；或無 passphrase 嘅 RSA PEM）。"
                    return
                }
                secret = text.trimmingCharacters(in: .whitespacesAndNewlines)
                installStatusMessage = nil
                if OpenSSHKeyGenerator.isEncryptedPrivateKey(secret) {
                    validationMessage = "已匯入受 passphrase 保護嘅私鑰：請輸入 passphrase 解鎖（之後先可以複製公鑰／安裝／連線）。"
                } else {
                    validationMessage = "已匯入私鑰：\(url.lastPathComponent)。按「儲存」存入 Keychain。"
                }
            } catch {
                validationMessage = "讀取檔案失敗：\(error.localizedDescription)"
            }
        }
    }

    // MARK: One-tap public key installation over SSH (password auth)

    private func beginInstall() {
        guard let publicKey = resolvedPublicKey() else {
            validationMessage = derivedKeyMessage ?? "請先輸入有效私鑰（如已加密，請填正確 passphrase）。"
            return
        }
        let host = draft.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let username = draft.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !username.isEmpty else {
            validationMessage = "請先填寫 SSH 伺服器地址同使用者名稱。"
            return
        }
        guard let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else {
            validationMessage = "SSH port 無效。"
            return
        }
        guard !installPassword.isEmpty else {
            validationMessage = "請輸入伺服器 SSH 密碼（只作今次安裝用）。"
            return
        }
        model.appendLog("準備安裝公鑰到 \(username)@\(host):\(port)")
        startInstall(host: host, port: port, username: username, password: installPassword, publicKey: publicKey, expectedHostKey: draft.hostKey)
    }

    @MainActor
    private func startInstall(host: String, port: UInt16, username: String, password: String, publicKey: String, expectedHostKey: HostKey?) {
        isInstallingKey = true
        installStatusMessage = nil
        installStatusIsError = false
        Task {
            let tunnel = SSHTunnel(
                target: SSHTarget(host: host, port: port, username: username),
                credential: .password(password)
            )
            do {
                _ = try await tunnel.connect(expectedHostKey: expectedHostKey)
                let result = try await tunnel.runCommand(OpenSSHKeyGenerator.authorizedKeysInstallCommand(publicKeyLine: publicKey))
                await tunnel.close()
                isInstallingKey = false
                if result.exitStatus == 0 {
                    installStatusIsError = false
                    let already = result.stdout.contains("ALREADY_PRESENT")
                    installStatusMessage = already
                        ? "呢條公鑰已經喺伺服器 ~/.ssh/authorized_keys，唔使重複加入。"
                        : "已成功安裝公鑰到伺服器 ~/.ssh/authorized_keys！而家可以用私鑰認證連線。"
                    model.appendLog("公鑰安裝完成：\(already ? "ALREADY_PRESENT" : "INSTALLED")")
                } else {
                    installStatusIsError = true
                    let details = (result.stderr + "\n" + result.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
                    installStatusMessage = "安裝失敗（exit \(result.exitStatus)）：\(details.suffix(300))"
                    model.appendLog("公鑰安裝失敗 exit=\(result.exitStatus) \(details.suffix(300))")
                }
            } catch {
                await tunnel.close()
                isInstallingKey = false
                if let tunnelError = error as? TunnelError {
                    switch tunnelError {
                    case .unknownHostKey(let key):
                        pendingInstallTrust = InstallTrust(discovered: key, previous: nil)
                        return
                    case .hostKeyMismatch(let expected, let actual):
                        pendingInstallTrust = InstallTrust(discovered: actual, previous: expected)
                        return
                    default:
                        break
                    }
                }
                installStatusIsError = true
                installStatusMessage = "安裝失敗：\(error.tunnelDescription())"
                model.appendLog("公鑰安裝失敗：\(error.tunnelDescription())")
            }
        }
    }

    /// Returns the cached public key, computing synchronously only as a fallback when a
    /// button is pressed before the debounced background probe has finished.
    private func resolvedPublicKey() -> String? {
        if !derivedInputSignature.isEmpty, derivedInputSignature == currentKeyInputSignature, let derivedPublicKey {
            return derivedPublicKey
        }
        return KeyProbe.evaluate(pem: trimmedSecret, passphrase: passphrase).publicKey
    }

    private var installTrustBinding: Binding<Bool> {
        Binding(
            get: { pendingInstallTrust != nil },
            set: { newValue in if !newValue { pendingInstallTrust = nil } }
        )
    }

    private var installTrustMessage: String {
        guard let trust = pendingInstallTrust else { return "" }
        var text = ""
        if let previous = trust.previous {
            text += "⚠️ 伺服器主機金鑰已改變！\n之前：\(previous.fingerprint)\n"
        }
        text += "主機：\(draft.host):\(portText)\n演算法：\(trust.discovered.algorithm)\n指紋：\(trust.discovered.fingerprint)\n\n核對過真係你嘅伺服器先好按「信任並安裝」。"
        return text
    }

    private func confirmInstallTrust() {
        guard let trust = pendingInstallTrust else { return }
        pendingInstallTrust = nil
        draft.hostKey = trust.discovered
        guard let publicKey = resolvedPublicKey() else { return }
        let host = draft.host.trimmingCharacters(in: .whitespacesAndNewlines)
        let username = draft.username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0, !host.isEmpty, !username.isEmpty else { return }
        startInstall(host: host, port: port, username: username, password: installPassword, publicKey: publicKey, expectedHostKey: trust.discovered)
    }

    // MARK: Host key

    @ViewBuilder
    private var hostKeySection: some View {
        Section {
            if let key = draft.hostKey {
                VStack(alignment: .leading, spacing: 4) {
                    Text(key.fingerprint)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    Text("演算法：\(key.algorithm)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Button("清除已信任金鑰（下次連線重新確認）", role: .destructive) {
                    draft.hostKey = nil
                }
            } else {
                Text("首次連線時會顯示伺服器嘅 SHA-256 指紋，確認後才會儲存。如果伺服器地址或 port 有改，舊金鑰會自動作廢。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("主機金鑰")
        }
    }

    // MARK: Aliases

    @ViewBuilder
    private var aliasesSection: some View {
        Section {
            ForEach($draft.aliases) { $alias in
                HStack(spacing: 6) {
                    TextField("網址 hostname", text: $alias.from)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.system(.footnote, design: .monospaced))
                    Image(systemName: "arrow.right")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("連線目標", text: $alias.to)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.system(.footnote, design: .monospaced))
                    Button(role: .destructive) {
                        draft.aliases.removeAll { $0.id == alias.id }
                    } label: {
                        Image(systemName: "trash")
                    }
                    .buttonStyle(.borderless)
                }
            }
            Button {
                draft.aliases.append(HostAlias())
            } label: {
                Label("新增 hostname 別名", systemImage: "plus.circle")
            }
        } header: {
            Text("Hostname 別名（選填）")
        } footer: {
            Text("例：左邊填 grafana.lan，右邊填 127.0.0.1。當你喺瀏覽器開 http://grafana.lan:3000，SSH 只會改成連去伺服器嘅 127.0.0.1，HTTP Host header 同 TLS SNI 保持 grafana.lan 不變。直接開 http://localhost:8080 就唔需要別名：App 內置咗 server.test → 127.0.0.1，並會自動將 localhost／127.0.0.1 網址改寫成 server.test（因為 iOS WebView 會繞過 loopback 嘅 proxy）。")
        }
    }

    // MARK: Bookmarks

    @ViewBuilder
    private var bookmarksSection: some View {
        Section {
            ForEach($draft.bookmarks) { $bookmark in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        TextField("名稱（例如：Grafana）", text: $bookmark.name)
                        Button(role: .destructive) {
                            draft.bookmarks.removeAll { $0.id == bookmark.id }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                    TextField("URL（例如 http://localhost:3000/）", text: $bookmark.url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.system(.footnote, design: .monospaced))
                }
                .padding(.vertical, 2)
            }
            Button {
                draft.bookmarks.append(Bookmark())
            } label: {
                Label("新增書籤", systemImage: "plus.circle")
            }
        } header: {
            Text("書籤 / 快速連結（選填）")
        } footer: {
            Text("書籤會顯示喺瀏覽器主頁同網址欄下面，方便一按就開內部服務，例如 http://localhost:8080、https://localhost:8443 或 http://grafana.lan:3000。")
        }
    }

    // MARK: Saving

    private func save() {
        var updated = draft
        updated.name = updated.name.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.host = updated.host.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.username = updated.username.trimmingCharacters(in: .whitespacesAndNewlines)

        guard let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else {
            validationMessage = "SSH port 要係 1–65535 嘅數字。"
            return
        }
        updated.port = port
        guard !updated.host.isEmpty else {
            validationMessage = "請填寫 SSH 伺服器 IP 或域名。"
            return
        }
        guard !updated.username.isEmpty else {
            validationMessage = "請填寫使用者名稱。"
            return
        }
        guard !secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            validationMessage = updated.authMethod == .password ? "請填寫密碼。" : "請貼上 SSH 私鑰（或按「產生新金鑰」）。"
            return
        }

        if updated.authMethod == .privateKey {
            // Use the cached probe result when it matches the current input; otherwise
            // evaluate once now (e.g. the user pressed Save immediately after pasting).
            if derivedInputSignature == currentKeyInputSignature, derivedPublicKey != nil {
                // already validated
            } else {
                let probe = KeyProbe.evaluate(pem: trimmedSecret, passphrase: passphrase)
                guard probe.isSupported, probe.publicKey != nil else {
                    validationMessage = probe.message ?? "私鑰無法解析，請檢查格式。"
                    return
                }
            }
            if !OpenSSHKeyGenerator.isSupportedPrivateKeyPEM(trimmedSecret) {
                validationMessage = "私鑰格式無效：只支援 OpenSSH Ed25519／RSA（可加密）或無 passphrase 嘅 RSA PEM。"
                return
            }
        }

        updated.aliases = updated.aliases.compactMap { alias in
            let from = alias.from.trimmingCharacters(in: .whitespacesAndNewlines)
            let to = alias.to.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !from.isEmpty, !to.isEmpty else { return nil }
            var cleaned = alias
            cleaned.from = from
            cleaned.to = to
            return cleaned
        }

        updated.bookmarks = updated.bookmarks.compactMap { bookmark in
            let url = bookmark.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !url.isEmpty else { return nil }
            var cleaned = bookmark
            let name = bookmark.name.trimmingCharacters(in: .whitespacesAndNewlines)
            cleaned.name = name.isEmpty ? url : name
            cleaned.url = url
            return cleaned
        }

        // Pointing the same profile at a different server/port invalidates its pinned host key.
        if let originalProfile, originalProfile.host != updated.host || originalProfile.port != updated.port {
            updated.hostKey = nil
        }

        do {
            let keyPassphrase = updated.authMethod == .privateKey ? passphrase : ""
            try model.saveProfile(updated, secret: secret, passphrase: keyPassphrase)
            dismiss()
        } catch {
            validationMessage = error.localizedDescription
        }
    }

    private var validationBinding: Binding<Bool> {
        Binding(
            get: { validationMessage != nil },
            set: { newValue in
                if !newValue { validationMessage = nil }
            }
        )
    }
}

struct ShareItem: Identifiable {
    let id = UUID()
    let url: URL
}

struct InstallTrust: Identifiable {
    let id = UUID()
    let discovered: HostKey
    let previous: HostKey?
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}


struct KeyProbeResult: Sendable {
    let publicKey: String?
    let message: String?
    let warning: Bool
    let isSupported: Bool
}

/// Pure key parsing/decryption helper that runs off the main thread.
enum KeyProbe {
    static func evaluate(pem: String, passphrase: String) -> KeyProbeResult {
        let trimmed = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return KeyProbeResult(publicKey: nil, message: nil, warning: false, isSupported: true)
        }
        guard let summary = OpenSSHPrivateKeyParser.summary(ofPEM: trimmed) else {
            return KeyProbeResult(
                publicKey: nil,
                message: "私鑰格式未確認：只支援 OpenSSH Ed25519／RSA（可加密）或無 passphrase 嘅 RSA PEM。",
                warning: true,
                isSupported: false
            )
        }
        guard summary.supported else {
            return KeyProbeResult(
                publicKey: nil,
                message: summary.unsupportedReason ?? "唔支援呢種私鑰格式。",
                warning: true,
                isSupported: false
            )
        }
        let pass = passphrase.isEmpty ? nil : passphrase
        if let publicKey = OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: trimmed, passphrase: pass) {
            return KeyProbeResult(publicKey: publicKey, message: nil, warning: false, isSupported: true)
        }
        if summary.isEncrypted {
            let message = passphrase.isEmpty
                ? "呢個私鑰有 passphrase 保護：請輸入 passphrase。"
                : "Passphrase 唔正確，請再試。"
            return KeyProbeResult(publicKey: nil, message: message, warning: true, isSupported: true)
        }
        return KeyProbeResult(publicKey: nil, message: "私鑰無法解析。", warning: true, isSupported: false)
    }
}

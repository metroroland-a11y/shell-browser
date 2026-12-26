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
                    }
                }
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
                .frame(minHeight: 140)

            HStack(spacing: 8) {
                Button {
                    if secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        generateKey()
                    } else {
                        showingGenerateConfirm = true
                    }
                } label: {
                    Label("產生新金鑰", systemImage: "key.horizontal.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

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

            if let publicKey = currentPublicKeyLine {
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

                    HStack(spacing: 8) {
                        Button {
                            UIPasteboard.general.string = publicKey
                            validationMessage = "已複製公鑰。可以喺伺服器執行：\necho '<公鑰>' >> ~/.ssh/authorized_keys"
                        } label: {
                            Label("複製公鑰", systemImage: "doc.on.doc")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Button {
                            sharePrivateKey()
                        } label: {
                            Label("AirDrop／分享私鑰", systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            } else if !secret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Text("私鑰格式未確認：只支援無 passphrase 嘅 OpenSSH Ed25519／RSA 或 RSA PEM 私鑰。")
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }
        }
    }

    private var currentPublicKeyLine: String? {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: trimmed)
    }

    private func generateKey() {
        let rawName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let suffix = rawName.isEmpty ? "iphone" : rawName.replacingOccurrences(of: " ", with: "-")
        let generated = OpenSSHKeyGenerator.generateEd25519(comment: "sshtunnel@\(suffix)")
        secret = generated.privateKeyPEM
        validationMessage = "已產生新 Ed25519 金鑰（只留喺呢部手機）。\n\n1. 複製下面嘅公鑰，加入伺服器嘅 ~/.ssh/authorized_keys。\n2. 可用「AirDrop／分享私鑰」備份或傳去其他裝置。\n3. 按「儲存」將私鑰存入 Keychain。"
    }

    private func sharePrivateKey() {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let filename: String
        if currentPublicKeyLine?.hasPrefix("ssh-ed25519 ") == true {
            filename = "id_ed25519"
        } else if currentPublicKeyLine?.hasPrefix("ssh-rsa ") == true {
            filename = "id_rsa"
        } else {
            filename = "ssh_private_key"
        }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(filename)
        do {
            if FileManager.default.fileExists(atPath: url.path) {
                try FileManager.default.removeItem(at: url)
            }
            try (trimmed + "\n").write(to: url, atomically: true, encoding: .utf8)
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
                guard OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: text) != nil else {
                    validationMessage = "匯入失敗：檔案唔係有效嘅無 passphrase SSH 私鑰（支援 OpenSSH Ed25519／RSA 或 RSA PEM）。"
                    return
                }
                secret = text.trimmingCharacters(in: .whitespacesAndNewlines)
                validationMessage = "已匯入私鑰：\(url.lastPathComponent)。按「儲存」存入 Keychain。"
            } catch {
                validationMessage = "讀取檔案失敗：\(error.localizedDescription)"
            }
        }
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
            validationMessage = updated.authMethod == .password ? "請填寫密碼。" : "請貼上 SSH 私鑰。"
            return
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
            try model.saveProfile(updated, secret: secret)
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

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

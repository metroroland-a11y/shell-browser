import SwiftUI
import TunnelCore

/// Shown when connecting to a server for the first time, or when its host key changed.
struct HostKeyPromptView: View {
    @EnvironmentObject private var model: AppModel
    let pending: PendingHostKey

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Label(
                        pending.isUpdate ? "伺服器主機金鑰已改變" : "首次連線：確認伺服器指紋",
                        systemImage: pending.isUpdate ? "exclamationmark.triangle.fill" : "checkmark.shield"
                    )
                    .font(.title3.bold())
                    .foregroundStyle(pending.isUpdate ? Color.orange : Color.primary)

                    Text(pending.isUpdate
                         ? "呢個可能係伺服器重裝／換咗 key，亦可能係中間人攻擊。只有喺你確定伺服器真係換咗 key 嘅情況下，先好信任新指紋。"
                         : "請核對以下 SHA-256 指紋同伺服器管理員提供嘅一致（例如喺伺服器執行 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`）。確認後會記住呢條金鑰，日後唔一致會拒絕連線。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    if let previous = pending.previous {
                        fingerprintBlock(title: "之前紀錄嘅指紋", fingerprint: previous.fingerprint, tint: .secondary)
                    }
                    fingerprintBlock(
                        title: "今次收到嘅指紋",
                        fingerprint: pending.discovered.fingerprint,
                        tint: pending.isUpdate ? .orange : .primary
                    )

                    VStack(alignment: .leading, spacing: 4) {
                        Text("伺服器")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("\(pending.profileName) — \(pending.discovered.algorithm)")
                            .font(.body)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("OpenSSH 公鑰")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(pending.discovered.openSSHKey)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .navigationTitle("主機金鑰確認")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { model.cancelPendingHostKey() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(pending.isUpdate ? "更新並連線" : "信任並連線") {
                        model.confirmPendingHostKey()
                    }
                    .fontWeight(.semibold)
                }
            }
        }
        .interactiveDismissDisabled()
    }

    private func fingerprintBlock(title: String, fingerprint: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(fingerprint)
                .font(.system(.callout, design: .monospaced))
                .foregroundStyle(tint)
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
        }
    }
}

/// Shown when a site presents a TLS certificate the system does not trust.
struct CertificatePromptView: View {
    @EnvironmentObject private var model: AppModel
    let prompt: CertificatePrompt

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Label("呢個網站嘅 HTTPS 憑證不受系統信任", systemImage: "lock.trianglebadge.exclamationmark")
                        .font(.title3.bold())
                    Text("可能係內部自簽憑證，或者有人嘗試攔截你嘅連線。只有喺你確認呢個指紋係正確嘅情況下先好繼續。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    infoBlock(title: "Host", value: prompt.host, monospaced: false)
                    infoBlock(title: "主體 (Subject)", value: prompt.subject, monospaced: false)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("SHA-256 憑證指紋")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(prompt.fingerprint)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 10))
                    }

                    if !prompt.isNew, let old = model.browserAuth.trustedFingerprint(for: prompt.host) {
                        Text("之前信任嘅指紋：\(old)")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }

                    Text("信任後只會對 \(prompt.host) 同呢個憑證指紋生效；其他網站唔受影響。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .navigationTitle("憑證確認")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { model.browserAuth.respondToCertificate(trust: false) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("信任並繼續") { model.browserAuth.respondToCertificate(trust: true) }
                        .fontWeight(.semibold)
                }
            }
        }
        .interactiveDismissDisabled()
    }

    private func infoBlock(title: String, value: String, monospaced: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .system(.callout, design: .monospaced) : .callout)
                .textSelection(.enabled)
        }
    }
}

/// Shown when an internal site asks for HTTP Basic/Digest authentication.
struct HTTPAuthPromptView: View {
    @EnvironmentObject private var model: AppModel
    let prompt: HTTPAuthPrompt

    @State private var username: String = ""
    @State private var password: String = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(prompt.host)
                    if !prompt.realm.isEmpty {
                        Text("Realm：\(prompt.realm)")
                            .foregroundStyle(.secondary)
                    }
                }
                Section("登入資料") {
                    TextField("使用者名稱", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("密碼", text: $password)
                }
            }
            .navigationTitle("網站要求登入")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { model.browserAuth.cancelHTTPAuth() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("登入") {
                        model.browserAuth.respondToHTTPAuth(username: username, password: password)
                    }
                    .disabled(username.isEmpty)
                }
            }
        }
        .interactiveDismissDisabled()
    }
}

/// Simple log viewer for diagnosing tunnel/proxy issues on-device.
struct DiagnosticsView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if model.logLines.isEmpty {
                    ContentUnavailableView {
                        Label("未有紀錄", systemImage: "text.alignleft")
                    } description: {
                        Text("連線同 proxy 嘅事件會顯示喺度。")
                    }
                } else {
                    ScrollView {
                        Text(model.logLines.joined(separator: "\n"))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding()
                    }
                }
            }
            .navigationTitle("診斷紀錄")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

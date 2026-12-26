import SwiftUI

/// Screen 1: manage SSH servers and the active tunnel.
struct TunnelsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showingNewProfile = false
    @State private var editingProfile: TunnelProfile?
    @State private var showingDiagnostics = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    statusSection
                }

                Section {
                    if model.profiles.isEmpty {
                        emptyProfilesRow
                    } else {
                        ForEach(model.profiles) { profile in
                            profileRow(profile)
                        }
                    }
                } header: {
                    Text("SSH 伺服器")
                } footer: {
                    Text("點一下伺服器可以編輯；按「連線」建立 SSH tunnel，然後去「瀏覽器」分頁經 tunnel 開伺服器上嘅內部網站。")
                }
            }
            .navigationTitle("SSH Tunnel")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        showingDiagnostics = true
                    } label: {
                        Label("診斷紀錄", systemImage: "text.alignleft")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showingNewProfile = true
                    } label: {
                        Label("新增伺服器", systemImage: "plus")
                    }
                }
            }
            .sheet(isPresented: $showingNewProfile) {
                TunnelEditorView(profile: nil)
                    .environmentObject(model)
            }
            .sheet(item: $editingProfile) { profile in
                TunnelEditorView(profile: profile)
                    .environmentObject(model)
            }
            .sheet(isPresented: $showingDiagnostics) {
                DiagnosticsView()
                    .environmentObject(model)
            }
        }
    }

    // MARK: Status card

    @ViewBuilder
    private var statusSection: some View {
        switch model.phase {
        case .disconnected:
            HStack(spacing: 12) {
                Image(systemName: "network.slash")
                    .font(.title2)
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("未連線")
                        .font(.headline)
                    Text("揀一部 SSH 伺服器再按「連線」。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)

        case .connecting:
            HStack(spacing: 12) {
                ProgressView()
                VStack(alignment: .leading, spacing: 2) {
                    Text("正在連線…")
                        .font(.headline)
                    if let profile = model.activeProfile {
                        Text(profile.endpoint)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
            .padding(.vertical, 4)

        case .connected(let port, let since):
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(.green)
                        .frame(width: 10, height: 10)
                    Text("已連線")
                        .font(.headline)
                    Spacer()
                    Text("由 \(since.formatted(date: .omitted, time: .shortened)) 開始")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let profile = model.activeProfile {
                    Text(profile.endpoint)
                        .font(.subheadline)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let key = profile.hostKey {
                        Text("主機金鑰 \(key.fingerprint)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }
                }
                Text("本地 proxy：127.0.0.1:\(String(port))")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)

                HStack(spacing: 12) {
                    Button {
                        model.selectedTab = .browser
                    } label: {
                        Label("開啟瀏覽器", systemImage: "globe")
                    }
                    .buttonStyle(.borderedProminent)

                    Button(role: .destructive) {
                        model.disconnect()
                    } label: {
                        Label("中斷連線", systemImage: "stop.circle")
                    }
                    .buttonStyle(.bordered)
                }

                Text("提示：App 退到背景時 iOS 會暫停 tunnel；返返嚟 App 會自動重新連線。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
    }

    // MARK: Profile rows

    private var emptyProfilesRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("仲未有 SSH 伺服器")
                .font(.subheadline.weight(.semibold))
            Text("加入伺服器嘅公開 IP、自訂 SSH port、使用者名稱同認證方式（密碼或私鑰）。")
                .font(.caption)
                .foregroundStyle(.secondary)
            Button {
                showingNewProfile = true
            } label: {
                Label("新增 SSH 伺服器", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(.vertical, 6)
    }

    private func profileRow(_ profile: TunnelProfile) -> some View {
        let isActive = model.activeProfileID == profile.id
        let isConnected: Bool = {
            if isActive, case .connected = model.phase { return true }
            return false
        }()
        let isConnecting: Bool = {
            if isActive, case .connecting = model.phase { return true }
            return false
        }()
        let anyConnecting: Bool = {
            if case .connecting = model.phase { return true }
            return false
        }()

        return HStack(spacing: 12) {
            Button {
                editingProfile = profile
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Text(profile.displayName)
                        .font(.headline)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(profile.endpoint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let key = profile.hostKey {
                        Text(key.fingerprint)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    } else {
                        Text("主機金鑰：未確認")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isConnecting {
                ProgressView()
                    .controlSize(.small)
                Text("連線中")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if isConnected {
                Button("瀏覽") {
                    model.selectedTab = .browser
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            } else {
                Button("連線") {
                    model.connect(profileID: profile.id)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(anyConnecting)
            }
        }
        .padding(.vertical, 4)
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) {
                model.deleteProfile(profile)
            } label: {
                Label("刪除", systemImage: "trash")
            }
        }
    }
}

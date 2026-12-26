import SwiftUI

/// Screen 2 wrapper: only shows the browser when an SSH tunnel is connected.
struct BrowserTabView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Group {
            if case .connected(let port, _) = model.phase, let profile = model.activeProfile {
                BrowserView(profile: profile, proxyPort: port)
                    .id(port)
            } else if case .connecting = model.phase {
                ContentUnavailableView {
                    Label("建立 tunnel 中…", systemImage: "hourglass")
                } description: {
                    Text("SSH 連線建立好之後，呢度就可以瀏覽伺服器上嘅內部網站。")
                }
            } else {
                ContentUnavailableView {
                    Label("未連線", systemImage: "network.slash")
                } description: {
                    Text("請先到「Tunnel」分頁建立 SSH tunnel，然後返嚟瀏覽伺服器上嘅內部網站。")
                } actions: {
                    Button("去 Tunnel 分頁") {
                        model.selectedTab = .tunnels
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
    }
}

/// In-app browser. Every request from its WKWebView goes through the local proxy
/// (127.0.0.1:proxyPort) → SSH direct-tcpip → destination as seen from the SSH server.
struct BrowserView: View {
    @EnvironmentObject private var model: AppModel
    let profile: TunnelProfile
    let proxyPort: UInt16

    @StateObject private var browser = BrowserController()
    @State private var addressText = ""
    @State private var showHome = true
    @State private var isLoading = false
    @State private var progress: Double = 0
    @State private var canGoBack = false
    @State private var canGoForward = false
    @State private var loadError: String?
    @State private var shareItem: ShareItem?
    @FocusState private var addressFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            addressBar
            if !profile.nonEmptyBookmarks.isEmpty {
                bookmarksBar
            }
            Divider()
            ZStack(alignment: .top) {
                WebViewContainer(
                    profile: profile,
                    proxyPort: proxyPort,
                    controller: browser,
                    auth: model.browserAuth,
                    onLog: { message in model.appendLog(message) },
                    addressText: $addressText,
                    isLoading: $isLoading,
                    progress: $progress,
                    canGoBack: $canGoBack,
                    canGoForward: $canGoForward,
                    loadError: $loadError,
                    showHome: $showHome
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                if showHome {
                    homeView
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Color(.systemGroupedBackground))
                } else if let loadError {
                    errorView(loadError)
                }
                if isLoading {
                    ProgressView(value: max(0.02, min(progress, 1)))
                        .progressViewStyle(.linear)
                        .frame(maxWidth: .infinity)
                }
            }
            .sheet(item: $model.browserAuth.httpAuthPrompt) { prompt in
                HTTPAuthPromptView(prompt: prompt)
                    .environmentObject(model)
            }
            bottomBar
        }
        .sheet(item: $model.browserAuth.certificatePrompt) { prompt in
            CertificatePromptView(prompt: prompt)
                .environmentObject(model)
        }
    }

    // MARK: Address / bookmarks bars

    private var addressBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "lock.shield")
                    .foregroundStyle(.secondary)
                    .font(.footnote)
                TextField("http://localhost:8080", text: $addressText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .submitLabel(.go)
                    .focused($addressFocused)
                    .onSubmit { navigate(addressText) }
                if !addressText.isEmpty {
                    Button {
                        addressText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

            Button("前往") {
                navigate(addressText)
            }
            .buttonStyle(.borderedProminent)
            .disabled(addressText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var bookmarksBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(profile.nonEmptyBookmarks) { bookmark in
                    Button {
                        navigate(bookmark.url)
                    } label: {
                        Label(bookmark.name, systemImage: "bookmark")
                            .font(.caption)
                            .lineLimit(1)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 8)
        }
    }

    // MARK: Home / error overlays

    private var homeView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(profile.displayName)
                        .font(.title2.bold())
                    Text("所有呢個瀏覽器嘅請求會經 SSH tunnel 送到 \(profile.host)，再由伺服器連去目標服務。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 6) {
                        Circle()
                            .fill(.green)
                            .frame(width: 8, height: 8)
                        Text("已連線 · 本地 proxy 127.0.0.1:\(String(proxyPort))")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }

                if !profile.nonEmptyBookmarks.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("快速連結")
                            .font(.headline)
                        ForEach(profile.nonEmptyBookmarks) { bookmark in
                            Button {
                                navigate(bookmark.url)
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "bookmark.fill")
                                        .foregroundStyle(.tint)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(bookmark.name)
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text(bookmark.url)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                    Spacer(minLength: 0)
                                    Image(systemName: "chevron.right")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("點樣開始？")
                            .font(.headline)
                        Text("喺上面網址欄輸入內部服務嘅 URL，例如 http://localhost:8080 或 https://localhost:8443。如果想一按即開，可以去「Tunnel」分頁編輯伺服器，加入書籤。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }

                if !profile.aliases.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Hostname 別名")
                            .font(.headline)
                        Text("以下 hostname 經 SSH 連去你設定嘅目標；HTTP Host header 同 TLS SNI 保持不變。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ForEach(profile.aliases) { alias in
                            HStack(spacing: 6) {
                                Text(alias.from)
                                    .font(.system(.footnote, design: .monospaced))
                                Image(systemName: "arrow.right")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                Text(alias.to)
                                    .font(.system(.footnote, design: .monospaced))
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }

                VStack(alignment: .leading, spacing: 6) {
                    Label("localhost 會自動改寫", systemImage: "arrow.triangle.2.circlepath")
                        .font(.headline)
                    Text("iOS 嘅 WebView 會強制繞過 localhost／127.0.0.1 嘅 proxy，所以 App 會自動將例如 http://localhost:3001 改寫成 http://server.test:3001 再經 SSH tunnel 連去伺服器嘅 127.0.0.1。你照填伺服器上服務真正嘅 port 就得，唔使預先設定 port。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                VStack(alignment: .leading, spacing: 6) {
                    Label("安全提示", systemImage: "exclamationmark.shield")
                        .font(.headline)
                    Text("只有呢個 App 內嘅瀏覽器會經 tunnel；Safari 或其他 App 唔會經 tunnel，亦連唔到伺服器上嘅內部服務。HTTPS 憑證如果係自簽，會另外彈出指紋確認。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
    }

    private func errorView(_ message: String) -> some View {
        VStack(spacing: 14) {
            Image(systemName: "wifi.exclamationmark")
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text("載入失敗")
                .font(.headline)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            HStack(spacing: 12) {
                Button("重試") {
                    reloadCurrent()
                }
                .buttonStyle(.borderedProminent)

                Button("返回主頁") {
                    showHome = true
                    loadError = nil
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
    }

    // MARK: Bottom toolbar

    private var bottomBar: some View {
        HStack {
            Button {
                browser.goBack()
            } label: {
                Image(systemName: "chevron.left")
                    .frame(width: 44, height: 36)
            }
            .disabled(!canGoBack)
            .accessibilityLabel("上一頁")

            Button {
                browser.goForward()
            } label: {
                Image(systemName: "chevron.right")
                    .frame(width: 44, height: 36)
            }
            .disabled(!canGoForward)
            .accessibilityLabel("下一頁")

            Spacer()

            Button {
                addressFocused = false
                showHome = true
                loadError = nil
            } label: {
                Image(systemName: "house")
                    .frame(width: 44, height: 36)
            }
            .accessibilityLabel("主頁")

            Spacer()

            Menu {
                Button {
                    downloadCurrentURL()
                } label: {
                    Label("下載目前網址檔案（圖片／檔案）", systemImage: "arrow.down.circle")
                }
                Button {
                    shareCurrentPagePDF()
                } label: {
                    Label("分享目前頁面（PDF）", systemImage: "doc.richtext")
                }
                if !browser.downloads.isEmpty {
                    Divider()
                    ForEach(browser.downloads) { item in
                        Button {
                            shareItem = ShareItem(url: item.url)
                        } label: {
                            Label(item.name, systemImage: "doc")
                        }
                    }
                }
            } label: {
                Image(systemName: "arrow.down.circle")
                    .frame(width: 44, height: 36)
            }
            .accessibilityLabel("下載與分享")

            if isLoading {
                Button {
                    browser.stopLoading()
                } label: {
                    Image(systemName: "xmark")
                        .frame(width: 44, height: 36)
                }
                .accessibilityLabel("停止載入")
            } else {
                Button {
                    reloadCurrent()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .frame(width: 44, height: 36)
                }
                .accessibilityLabel("重新載入")
            }
        }
        .font(.system(size: 17, weight: .medium))
        .padding(.horizontal, 16)
        .padding(.top, 4)
        .padding(.bottom, 2)
        .background(Color(.systemBackground))
        .sheet(item: $shareItem) { item in
            ShareSheet(items: [item.url])
        }
    }

    // MARK: Actions

    private func navigate(_ raw: String) {
        guard let url = BrowserURL.normalize(raw) else {
            loadError = "網址無效。請輸入例如 http://localhost:8080 或 https://localhost:8443。"
            return
        }
        addressFocused = false
        addressText = url.absoluteString
        showHome = false
        loadError = nil
        browser.load(url)
    }

    private func reloadCurrent() {
        loadError = nil
        if let url = BrowserURL.normalize(addressText) {
            showHome = false
            browser.load(url)
        } else {
            browser.reload()
        }
    }

    /// Downloads whatever URL the WebView is currently showing (e.g. an image or file
    /// opened directly) and presents the iOS share sheet when it finishes.
    private func downloadCurrentURL() {
        guard let url = browser.webView?.url ?? BrowserURL.normalize(addressText),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            loadError = "冇有效網址可以下載。"
            return
        }
        loadError = nil
        browser.startDownload(url: url)
    }

    /// Renders the current page to a PDF and presents the share sheet.
    private func shareCurrentPagePDF() {
        loadError = nil
        browser.createPDF { result in
            switch result {
            case .success(let url):
                shareItem = ShareItem(url: url)
            case .failure(let error):
                loadError = "產生 PDF 失敗：\(error.localizedDescription)"
            }
        }
    }
}

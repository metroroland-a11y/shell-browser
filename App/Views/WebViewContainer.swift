import SwiftUI
import WebKit
import Network
import Security
import UIKit

/// Hosts the WKWebView that browses through the SSH tunnel.
///
/// Key piece: `WKWebsiteDataStore.proxyConfigurations` (iOS 17+, public API) points
/// WebKit's networking at our loopback proxy, with `allowFailover = false` so traffic
/// never silently falls back to a direct connection if the proxy is gone.
struct WebViewContainer: UIViewRepresentable {
    let profile: TunnelProfile
    let proxyPort: UInt16
    let controller: BrowserController
    let auth: BrowserAuthModel
    let onLog: (String) -> Void

    @Binding var addressText: String
    @Binding var isLoading: Bool
    @Binding var progress: Double
    @Binding var canGoBack: Bool
    @Binding var canGoForward: Bool
    @Binding var loadError: String?
    @Binding var showHome: Bool

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()

        // A fresh non-persistent store per WebView creation: WebKit has had bugs where
        // changing proxyConfigurations (our loopback port changes on every reconnect)
        // on an already-used store kept using the old connection pool and bypassed the
        // proxy. A brand-new store with the proxy set before first use avoids that.
        let dataStore = WKWebsiteDataStore.nonPersistent()
        if let nwPort = NWEndpoint.Port(rawValue: proxyPort) {
            var proxy = ProxyConfiguration(
                httpCONNECTProxy: .hostPort(host: NWEndpoint.Host("127.0.0.1"), port: nwPort),
                tlsOptions: nil
            )
            proxy.allowFailover = false
            dataStore.proxyConfigurations = [proxy]
        }
        configuration.websiteDataStore = dataStore
        configuration.defaultWebpagePreferences.allowsContentJavaScript = true
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = true
        configuration.allowsInlineMediaPlayback = true
        configuration.mediaTypesRequiringUserActionForPlayback = []

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        webView.allowsLinkPreview = true
        webView.isInspectable = true
        webView.scrollView.keyboardDismissMode = .onDrag
        webView.backgroundColor = .systemBackground
        webView.isOpaque = true

        context.coordinator.webView = webView
        context.coordinator.auth = auth
        controller.attach(webView)
        controller.startDownloadHandler = { [weak coordinator = context.coordinator] url in
            coordinator?.startDownload(url: url)
        }
        onLog("瀏覽器：建立 WebView（proxy 127.0.0.1:\(proxyPort)）")
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {
        context.coordinator.parent = self
        context.coordinator.auth = auth
        controller.attach(uiView)
        controller.startDownloadHandler = { [weak coordinator = context.coordinator] url in
            coordinator?.startDownload(url: url)
        }
    }
}

extension WebViewContainer {
    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
        var parent: WebViewContainer
        weak var webView: WKWebView?
        var auth: BrowserAuthModel?
        private var downloadDestinations: [ObjectIdentifier: URL] = [:]

        init(_ parent: WebViewContainer) {
            self.parent = parent
            super.init()
        }

        // MARK: Navigation policy

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let url = navigationAction.request.url, let scheme = url.scheme?.lowercased() else {
                decisionHandler(.cancel)
                return
            }
            if scheme == "http" || scheme == "https" {
                // iOS WKWebView always bypasses proxyConfigurations for loopback hosts
                // (localhost / 127.0.0.0/8 / ::1). Rewrite those navigations to the
                // synthetic `server.test` host, which the SSH proxy maps to 127.0.0.1.
                if let rewritten = BrowserURL.rewritingLoopbackHost(in: url) {
                    if navigationAction.targetFrame == nil || navigationAction.targetFrame?.isMainFrame == true {
                        var request = navigationAction.request
                        request.url = rewritten
                        parent.onLog("瀏覽器：\(url.host ?? "") 改寫為 \(rewritten.absoluteString)")
                        webView.load(request)
                        decisionHandler(.cancel)
                    } else {
                        parent.onLog("瀏覽器：已阻擋 loopback iframe（iOS 會繞過 proxy）：\(url.absoluteString)")
                        decisionHandler(.cancel)
                    }
                    return
                }
                if navigationAction.shouldPerformDownload {
                    decisionHandler(.download)
                    return
                }
                if navigationAction.targetFrame == nil {
                    // target="_blank" / window.open fallback: keep it inside the tunnelled web view.
                    webView.load(navigationAction.request)
                    decisionHandler(.cancel)
                    return
                }
                decisionHandler(.allow)
                return
            }
            if scheme == "about" || scheme == "data" || scheme == "blob" {
                decisionHandler(.allow)
                return
            }
            // Never hand internal URLs to other apps (they would bypass the tunnel anyway).
            decisionHandler(.cancel)
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationResponse: WKNavigationResponse,
            decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
        ) {
            let httpResponse = navigationResponse.response as? HTTPURLResponse
            let disposition = httpResponse?.value(forHTTPHeaderField: "Content-Disposition")?.lowercased() ?? ""
            if !navigationResponse.canShowMIMEType || disposition.contains("attachment") {
                decisionHandler(.download)
                return
            }
            decisionHandler(.allow)
        }

        // MARK: Navigation lifecycle

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            parent.isLoading = true
            parent.progress = 0
            parent.loadError = nil
            parent.showHome = false
            parent.onLog("瀏覽器：開始載入 \(webView.url?.absoluteString ?? "?")")
        }

        func webView(_ webView: WKWebView, didReceiveServerRedirectForProvisionalNavigation navigation: WKNavigation!) {
            if let url = webView.url {
                parent.addressText = url.absoluteString
            }
        }

        func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
            parent.isLoading = true
            parent.showHome = false
            syncNavigationState(webView)
            if let url = webView.url {
                parent.addressText = url.absoluteString
            }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            parent.isLoading = false
            parent.progress = 1
            parent.loadError = nil
            parent.showHome = false
            syncNavigationState(webView)
            if let url = webView.url {
                parent.addressText = url.absoluteString
                parent.onLog("瀏覽器：載入完成 \(url.absoluteString)")
            }
        }

        func webView(
            _ webView: WKWebView,
            didFailProvisionalNavigation navigation: WKNavigation!,
            withError error: Error
        ) {
            handleFailure(error, webView: webView)
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            handleFailure(error, webView: webView)
        }

        func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
            if webView.url != nil {
                webView.reload()
            }
        }

        private func syncNavigationState(_ webView: WKWebView) {
            parent.canGoBack = webView.canGoBack
            parent.canGoForward = webView.canGoForward
        }

        private func handleFailure(_ error: Error, webView: WKWebView) {
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                return
            }
            // WebKit's "frame load interrupted by policy change" (e.g. response turned into a download).
            if nsError.domain == "WebKitErrorDomain" && nsError.code == 102 {
                return
            }
            parent.isLoading = false
            parent.showHome = false
            parent.loadError = Self.friendlyMessage(for: error)
            let urlText = webView.url?.absoluteString ?? "?"
            let ns = error as NSError
            parent.onLog("瀏覽器：載入失敗 \(urlText) — \(ns.domain) \(ns.code) \(error.localizedDescription)")
            syncNavigationState(webView)
        }

        static func friendlyMessage(for error: Error) -> String {
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain {
                switch nsError.code {
                case NSURLErrorCannotConnectToHost:
                    return "連唔到目標伺服器。請確認 SSH tunnel 仍然連線、目標 hostname／port 正確（SSH server 會代為連接）。"
                case NSURLErrorTimedOut:
                    return "連線逾時。SSH server 可能連唔到目標，或者目標服務沒有回應。"
                case NSURLErrorNotConnectedToInternet, NSURLErrorNetworkConnectionLost:
                    return "網絡連線中斷，SSH tunnel 可能已經斷開。請返去 Tunnel 分頁重新連線。"
                case NSURLErrorCannotFindHost:
                    return "SSH server 解唔到呢個 hostname。可以喺伺服器設定加 hostname 別名（指向 127.0.0.1），或者直接用 localhost。"
                case NSURLErrorServerCertificateUntrusted,
                     NSURLErrorServerCertificateHasUnknownRoot,
                     NSURLErrorServerCertificateHasBadDate,
                     NSURLErrorServerCertificateNotYetValid:
                    return "HTTPS 憑證驗證失敗。如果係自簽憑證，請喺憑證確認提示中核對指紋並選擇信任。"
                default:
                    break
                }
            }
            return nsError.localizedDescription
        }

        // MARK: Authentication challenges (TLS pinning + HTTP auth)

        func webView(
            _ webView: WKWebView,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            handleChallenge(challenge, completionHandler: completionHandler)
        }

        func download(
            _ download: WKDownload,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            handleChallenge(challenge, completionHandler: completionHandler)
        }

        private func handleChallenge(
            _ challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            let method = challenge.protectionSpace.authenticationMethod

            if method == NSURLAuthenticationMethodServerTrust, let trust = challenge.protectionSpace.serverTrust {
                var trustError: CFError?
                if SecTrustEvaluateWithError(trust, &trustError) {
                    completionHandler(.performDefaultHandling, nil)
                    return
                }
                guard let fingerprint = CertificateInfo.fingerprint(of: trust) else {
                    completionHandler(.performDefaultHandling, nil)
                    return
                }
                let host = challenge.protectionSpace.host
                if let auth, auth.isTrusted(host: host, fingerprint: fingerprint) {
                    completionHandler(.useCredential, URLCredential(trust: trust))
                    return
                }
                if let auth {
                    parent.onLog("瀏覽器：HTTPS 憑證不受系統信任 \(host) \(fingerprint)")
                    auth.promptForCertificate(
                        host: host,
                        trust: trust,
                        fingerprint: fingerprint,
                        subject: CertificateInfo.subject(of: trust),
                        completion: completionHandler
                    )
                } else {
                    completionHandler(.performDefaultHandling, nil)
                }
                return
            }

            if method == NSURLAuthenticationMethodHTTPBasic || method == NSURLAuthenticationMethodHTTPDigest {
                if let auth {
                    let space = challenge.protectionSpace
                    let host = space.port == 0 ? space.host : "\(space.host):\(space.port)"
                    auth.promptForHTTPAuth(
                        host: host,
                        realm: space.realm ?? "",
                        completion: completionHandler
                    )
                } else {
                    completionHandler(.performDefaultHandling, nil)
                }
                return
            }

            completionHandler(.performDefaultHandling, nil)
        }

        // MARK: WKUIDelegate

        func webView(
            _ webView: WKWebView,
            contextMenuConfigurationForElement elementInfo: WKContextMenuElementInfo,
            completionHandler: @escaping (UIContextMenuConfiguration?) -> Void
        ) {
            guard let rawURL = elementInfo.linkURL else {
                completionHandler(nil)
                return
            }
            let url = BrowserURL.rewritingLoopbackHost(in: rawURL) ?? rawURL
            guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
                completionHandler(nil)
                return
            }
            let configuration = UIContextMenuConfiguration(identifier: nil, previewProvider: nil) { [weak self] _ in
                let download = UIAction(title: "下載並分享", image: UIImage(systemName: "arrow.down.circle")) { _ in
                    self?.startDownload(url: url)
                }
                let open = UIAction(title: "在此分頁開啟", image: UIImage(systemName: "safari")) { _ in
                    webView.load(URLRequest(url: url))
                }
                let copy = UIAction(title: "複製連結", image: UIImage(systemName: "doc.on.doc")) { _ in
                    UIPasteboard.general.string = url.absoluteString
                }
                return UIMenu(children: [download, open, copy])
            }
            completionHandler(configuration)
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if navigationAction.targetFrame == nil {
                var request = navigationAction.request
                if let url = request.url, let rewritten = BrowserURL.rewritingLoopbackHost(in: url) {
                    request.url = rewritten
                    parent.onLog("瀏覽器：新視窗 \(url.host ?? "") 改寫為 \(rewritten.absoluteString)")
                }
                webView.load(request)
            }
            return nil
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptAlertPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping () -> Void
        ) {
            guard let top = topViewController() else {
                completionHandler()
                return
            }
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "好", style: .default) { _ in completionHandler() })
            top.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptConfirmPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (Bool) -> Void
        ) {
            guard let top = topViewController() else {
                completionHandler(false)
                return
            }
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "好", style: .default) { _ in completionHandler(true) })
            top.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptTextInputPanelWithPrompt prompt: String,
            defaultText: String?,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (String?) -> Void
        ) {
            guard let top = topViewController() else {
                completionHandler(nil)
                return
            }
            let alert = UIAlertController(title: nil, message: prompt, preferredStyle: .alert)
            alert.addTextField { field in
                field.text = defaultText
                field.autocapitalizationType = .none
                field.autocorrectionType = .no
            }
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(nil) })
            alert.addAction(UIAlertAction(title: "好", style: .default) { [weak alert] _ in
                completionHandler(alert?.textFields?.first?.text)
            })
            top.present(alert, animated: true)
        }

        // MARK: WKDownloadDelegate

        /// Starts a WebKit download for `url` (for example the current image/file URL or a
        /// long-pressed link). Runs in WebKit's network process with the data store's proxy.
        func startDownload(url: URL) {
            guard let webView else { return }
            guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else { return }
            var request = URLRequest(url: url)
            request.timeoutInterval = 120
            parent.onLog("瀏覽器：開始下載 \(url.absoluteString)")
            webView.startDownload(using: request) { [weak self] download in
                download.delegate = self
            }
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            download.delegate = self
        }

        func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
            download.delegate = self
        }

        func download(
            _ download: WKDownload,
            decideDestinationUsing response: URLResponse,
            suggestedFilename: String,
            completionHandler: @escaping (URL?) -> Void
        ) {
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("SSHTunnelDownloads", isDirectory: true)
                .appendingPathComponent(UUID().uuidString, isDirectory: true)
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                let rawName = URL(fileURLWithPath: suggestedFilename).lastPathComponent
                let safeName = rawName.isEmpty ? "download" : rawName
                let destination = directory.appendingPathComponent(safeName)
                downloadDestinations[ObjectIdentifier(download)] = destination
                completionHandler(destination)
            } catch {
                completionHandler(nil)
            }
        }

        func downloadDidFinish(_ download: WKDownload) {
            guard let destination = downloadDestinations.removeValue(forKey: ObjectIdentifier(download)),
                  FileManager.default.fileExists(atPath: destination.path) else {
                return
            }
            parent.onLog("瀏覽器：下載完成 \(destination.lastPathComponent)")
            parent.controller.recordDownload(destination)
            presentShareSheet(for: destination)
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
            downloadDestinations.removeValue(forKey: ObjectIdentifier(download))
            parent.onLog("瀏覽器：下載失敗 \(error.localizedDescription)")
            parent.loadError = "下載失敗：\(error.localizedDescription)"
        }

        // MARK: Presentation helpers

        private func presentShareSheet(for url: URL) {
            guard let top = topViewController() else { return }
            let activity = UIActivityViewController(activityItems: [url], applicationActivities: nil)
            if let popover = activity.popoverPresentationController {
                popover.sourceView = top.view
                popover.sourceRect = CGRect(x: top.view.bounds.midX, y: top.view.bounds.midY, width: 0, height: 0)
                popover.permittedArrowDirections = []
            }
            top.present(activity, animated: true)
        }

        private func topViewController() -> UIViewController? {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            let window = scenes.flatMap { $0.windows }.first(where: { $0.isKeyWindow }) ?? scenes.first?.windows.first
            var top = window?.rootViewController
            while let presented = top?.presentedViewController {
                top = presented
            }
            if let navigation = top as? UINavigationController {
                top = navigation.visibleViewController ?? navigation
            } else if let tab = top as? UITabBarController {
                top = tab.selectedViewController ?? tab
            }
            return top
        }
    }
}

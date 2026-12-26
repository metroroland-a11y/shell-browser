import Foundation
import SwiftUI
import WebKit

enum BrowserURL {
    /// Adds `http://` when no scheme is present and only allows http/https URLs.
    static func normalize(_ input: String) -> URL? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var candidate = trimmed
        if !candidate.contains("://") {
            candidate = "http://" + candidate
        }
        var url = URL(string: candidate)
        if url == nil, let encoded = candidate.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) {
            url = URL(string: encoded)
        }
        guard let url,
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host,
              !host.isEmpty else {
            return nil
        }
        return rewritingLoopbackHost(in: url) ?? url
    }

    /// True for hosts WKWebView refuses to send through its configured proxy
    /// (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`).
    static func isLoopbackHost(_ host: String) -> Bool {
        let value = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if value == "localhost" || value.hasSuffix(".localhost") { return true }
        if value == "::1" || value == "0:0:0:0:0:0:0:1" { return true }
        if value.hasPrefix("127.") { return true }
        return false
    }

    /// Replaces a loopback host with `server.test` (which the SSH proxy maps to
    /// 127.0.0.1 on the server), keeping scheme, port, path, query and fragment.
    /// Returns `nil` when the URL is not a loopback http(s) URL.
    static func rewritingLoopbackHost(in url: URL) -> URL? {
        guard let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, isLoopbackHost(host) else {
            return nil
        }
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        components.host = TunnelProfile.syntheticLoopbackHost
        return components.url
    }
}

/// Thin bridge so SwiftUI buttons can drive the WKWebView created by `WebViewContainer`.
/// Always used from the main thread (SwiftUI actions / UIViewRepresentable callbacks).
final class BrowserController: ObservableObject {
    weak var webView: WKWebView?
    private var lastRequestedURL: URL?

    func attach(_ webView: WKWebView) {
        self.webView = webView
    }

    func load(_ url: URL) {
        lastRequestedURL = url
        guard let webView else { return }
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        webView.load(request)
    }

    func goBack() {
        webView?.goBack()
    }

    func goForward() {
        webView?.goForward()
    }

    func reload() {
        guard let webView else { return }
        if webView.url != nil {
            webView.reload()
        } else if let lastRequestedURL {
            var request = URLRequest(url: lastRequestedURL)
            request.timeoutInterval = 30
            webView.load(request)
        }
    }

    func stopLoading() {
        webView?.stopLoading()
    }
}

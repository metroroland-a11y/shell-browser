import Foundation
import TunnelCore

enum AuthMethod: String, Codable, CaseIterable, Identifiable {
    case password
    case privateKey

    var id: String { rawValue }

    var title: String {
        switch self {
        case .password: return "密碼"
        case .privateKey: return "SSH 私鑰"
        }
    }
}

struct HostAlias: Codable, Identifiable, Hashable {
    var id = UUID()
    var from: String = ""
    var to: String = "127.0.0.1"
}

struct Bookmark: Codable, Identifiable, Hashable {
    var id = UUID()
    var name: String = ""
    var url: String = "http://localhost:8080/"
}

/// Everything about one SSH server, except the password / private key which live in the Keychain.
struct TunnelProfile: Codable, Identifiable, Equatable {
    var id = UUID()
    var name: String = ""
    var host: String = ""
    var port: UInt16 = 22
    var username: String = ""
    var authMethod: AuthMethod = .password
    /// Pinned host key. `nil` means the next connection must be confirmed by the user.
    var hostKey: HostKey?
    var aliases: [HostAlias] = []
    var bookmarks: [Bookmark] = []
    var createdAt: Date = Date()
    var updatedAt: Date = Date()

    var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return "\(username)@\(host)"
    }

    var endpoint: String {
        "\(username)@\(host):\(port)"
    }

    /// Built-in alias used because WKWebView on iOS always bypasses its proxy for
    /// loopback hosts (`localhost`, `127.0.0.0/8`, `::1`). BrowserURL rewrites those
    /// URLs to `server.test`, which the proxy dials as `127.0.0.1` on the SSH server.
    static let syntheticLoopbackHost = "server.test"
    static let builtinAliases: [String: String] = [syntheticLoopbackHost: "127.0.0.1"]

    /// Hostname aliases prepared for TunnelCore (`from` lowercased, empty rows dropped).
    var aliasMap: [String: String] {
        var map: [String: String] = Self.builtinAliases
        for alias in aliases {
            let from = alias.from.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let to = alias.to.trimmingCharacters(in: .whitespacesAndNewlines)
            if !from.isEmpty, !to.isEmpty {
                map[from] = to
            }
        }
        return map
    }

    var nonEmptyBookmarks: [Bookmark] {
        bookmarks.filter { !$0.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }
}

enum AppTab: Hashable {
    case tunnels
    case browser
}

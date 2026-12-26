import Foundation
import NIOCore
import NIOPosix
import NIOConcurrencyHelpers

/// Loopback proxy that forwards every accepted connection through the SSH tunnel.
///
/// It binds to `127.0.0.1` only (never `0.0.0.0`), so nothing outside the device
/// can reach it and no Local Network permission prompt is involved.
public final class LocalProxyServer: @unchecked Sendable {
    private let tunnel: SSHTunnel
    private let mode: ProxyMode
    private let aliases: [String: String]
    private let bindHost: String
    private let requestedPort: UInt16
    private let openTimeout: TimeAmount
    private let log: (@Sendable (String) -> Void)?
    private let serverChannel = NIOLockedValueBox<Channel?>(nil)

    public init(
        tunnel: SSHTunnel,
        mode: ProxyMode = .http,
        aliases: [String: String] = [:],
        bindHost: String = "127.0.0.1",
        port: UInt16 = 0,
        openTimeout: TimeAmount = .seconds(20),
        log: (@Sendable (String) -> Void)? = nil
    ) throws {
        guard tunnel.eventLoop != nil, tunnel.group != nil else {
            throw TunnelError.notConnected
        }
        self.tunnel = tunnel
        self.mode = mode
        self.aliases = aliases
        self.bindHost = bindHost
        self.requestedPort = port
        self.openTimeout = openTimeout
        self.log = log
    }

    /// Binds the listener. Returns the actual loopback port (useful when `port == 0`).
    public func start() async throws -> UInt16 {
        guard let group = tunnel.group else {
            throw TunnelError.notConnected
        }
        let tunnel = self.tunnel
        let mode = self.mode
        let aliases = self.aliases
        let timeout = self.openTimeout
        let log = self.log

        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.tcpOption(.tcp_nodelay), value: 1)
            .childChannelInitializer { channel in
                return channel.eventLoop.makeCompletedFuture {
                    let handler = ProxyConnectionHandler(
                        tunnel: tunnel,
                        mode: mode,
                        aliases: aliases,
                        openTimeout: timeout,
                        log: log
                    )
                    try channel.pipeline.syncOperations.addHandler(handler)
                }
            }

        let channel = try await bootstrap.bind(host: bindHost, port: Int(requestedPort)).get()
        serverChannel.withLockedValue { $0 = channel }
        guard let rawPort = channel.localAddress?.port, let port = UInt16(exactly: rawPort) else {
            try? await channel.close().get()
            serverChannel.withLockedValue { $0 = nil }
            throw TunnelError.proxyError("無法取得本地 proxy port")
        }
        return port
    }

    public var port: UInt16? {
        serverChannel.withLockedValue { channel in
            guard let rawPort = channel?.localAddress?.port else { return nil }
            return UInt16(exactly: rawPort)
        }
    }

    public func stop() async {
        let channel = serverChannel.withLockedValue { box -> Channel? in
            let current = box
            box = nil
            return current
        }
        if let channel {
            try? await channel.close().get()
        }
    }
}

/// High-level convenience wrapper: one SSH connection + its loopback proxy.
///
/// A session is single-use; after `stop()` (or a failed `start`) create a new one.
public final class TunnelSession: @unchecked Sendable {
    public let target: SSHTarget
    private let credential: SSHCredential

    private struct State {
        var tunnel: SSHTunnel?
        var proxy: LocalProxyServer?
        var info: SSHTunnelInfo?
        var proxyPort: UInt16?
    }
    private let box = NIOLockedValueBox(State())

    public init(target: SSHTarget, credential: SSHCredential) {
        self.target = target
        self.credential = credential
    }

    public var info: SSHTunnelInfo? {
        box.withLockedValue { $0.info }
    }

    public var proxyPort: UInt16? {
        box.withLockedValue { $0.proxyPort }
    }

    public var isConnected: Bool {
        box.withLockedValue { state in
            guard let proxy = state.proxy, let tunnel = state.tunnel else { return false }
            return proxy.port != nil && tunnel.isConnected
        }
    }

    /// Connects, authenticates and starts the loopback proxy.
    @discardableResult
    public func start(
        expectedHostKey: HostKey?,
        proxyMode: ProxyMode = .http,
        aliases: [String: String] = [:],
        preferredProxyPort: UInt16 = 0,
        log: (@Sendable (String) -> Void)? = nil
    ) async throws -> UInt16 {
        let existing = box.withLockedValue { state -> Bool in
            let running = state.tunnel != nil
            // Reset in all cases: a previous session object cannot be reused after stop().
            state = State()
            return running
        }
        _ = existing

        let tunnel = SSHTunnel(target: target, credential: credential)
        let info = try await tunnel.connect(expectedHostKey: expectedHostKey)
        do {
            let proxy = try LocalProxyServer(
                tunnel: tunnel,
                mode: proxyMode,
                aliases: aliases,
                port: preferredProxyPort,
                log: log
            )
            let port = try await proxy.start()
            box.withLockedValue { state in
                state.tunnel = tunnel
                state.proxy = proxy
                state.info = info
                state.proxyPort = port
            }
            return port
        } catch {
            await tunnel.close()
            throw error
        }
    }

    /// Runs a command on the SSH server through the active connection (SSH exec channel).
    public func runCommand(_ command: String, timeout: TimeAmount = .seconds(20)) async throws -> SSHCommandResult {
        guard let tunnel = box.withLockedValue({ $0.tunnel }) else {
            throw TunnelError.notConnected
        }
        return try await tunnel.runCommand(command, timeout: timeout)
    }

    /// Stops the proxy and closes the SSH connection.
    public func stop() async {
        let (proxy, tunnel) = box.withLockedValue { state -> (LocalProxyServer?, SSHTunnel?) in
            let result = (state.proxy, state.tunnel)
            state = State()
            return result
        }
        if let proxy {
            await proxy.stop()
        }
        if let tunnel {
            await tunnel.close()
        }
    }
}

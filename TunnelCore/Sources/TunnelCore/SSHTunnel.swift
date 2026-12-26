import Foundation
import NIOCore
import NIOPosix
import NIOSSH
import NIOConcurrencyHelpers
import Crypto

/// Decides whether the server's host key is trusted.
///
/// Two-phase trust-on-first-use:
///  * `expected == nil`  -> the handshake is always rejected with `.unknownHostKey(discovered)`.
///    The UI shows the fingerprint, the user confirms, and the app reconnects with `expected` set.
///  * `expected != nil`  -> accepted only if the SHA-256 fingerprint matches, otherwise
///    rejected with `.hostKeyMismatch`. This blocks silent MITM after the first trust.
final class HostKeyValidator: NIOSSHClientServerAuthenticationDelegate, @unchecked Sendable {
    let expected: HostKey?
    let discovered = NIOLockedValueBox<HostKey?>(nil)

    init(expected: HostKey?) {
        self.expected = expected
    }

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        let info = HostKey(publicKey: hostKey)
        self.discovered.withLockedValue { $0 = info }
        if let expected {
            if expected.fingerprint == info.fingerprint {
                validationCompletePromise.succeed(())
            } else {
                validationCompletePromise.fail(TunnelError.hostKeyMismatch(expected: expected, actual: info))
            }
        } else {
            validationCompletePromise.fail(TunnelError.unknownHostKey(info))
        }
    }
}

/// Offers the configured credential exactly once.
final class ClientAuthDelegate: NIOSSHClientUserAuthenticationDelegate, @unchecked Sendable {
    private let username: String
    private let offer: NIOSSHUserAuthenticationOffer.Offer
    private let attempts = NIOLockedValueBox(0)

    init(username: String, offer: NIOSSHUserAuthenticationOffer.Offer) {
        self.username = username
        self.offer = offer
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        let attempt = attempts.withLockedValue { value -> Int in
            let current = value
            value += 1
            return current
        }
        if attempt == 0 {
            nextChallengePromise.succeed(
                NIOSSHUserAuthenticationOffer(
                    username: username,
                    serviceName: "ssh-connection",
                    offer: offer
                )
            )
        } else {
            // All offers rejected (or the configured method was not accepted, e.g. a server
            // that only allows keyboard-interactive / 2FA). Tell the user something useful.
            nextChallengePromise.fail(
                TunnelError.authenticationFailed("伺服器拒絕咗呢個認證方式（只支援 password 同 publickey；如果伺服器啟用咗 2FA / keyboard-interactive 就未能支援）")
            )
        }
    }
}

/// Watches the SSH pipeline for authentication success / failure after TCP connect.
final class AuthWaiterHandler: ChannelInboundHandler {
    typealias InboundIn = Any

    private let promise: EventLoopPromise<Void>
    private var completed = false

    init(promise: EventLoopPromise<Void>) {
        self.promise = promise
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent, !completed {
            completed = true
            promise.succeed(())
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if !completed {
            completed = true
            promise.fail(error)
        }
        context.close(promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        if !completed {
            completed = true
            promise.fail(TunnelError.connectionFailed("SSH 連線在認證完成前已關閉"))
        }
        context.fireChannelInactive()
    }
}

/// A single SSH connection that can open `direct-tcpip` channels (SSH local/dynamic
/// port forwarding). Create a new instance for every connection attempt.
public final class SSHTunnel: @unchecked Sendable {
    public let target: SSHTarget
    private let credential: SSHCredential

    struct Box {
        var channel: Channel?
        var hostKey: HostKey?
        var group: MultiThreadedEventLoopGroup?
    }
    let box = NIOLockedValueBox(Box())

    public init(target: SSHTarget, credential: SSHCredential) {
        self.target = target
        self.credential = credential
    }

    public var isConnected: Bool {
        box.withLockedValue { box in
            guard let channel = box.channel else { return false }
            return channel.isActive
        }
    }

    public var hostKey: HostKey? {
        box.withLockedValue { $0.hostKey }
    }

    /// Event loop the SSH connection runs on. The local proxy shares this event loop group.
    /// `nil` until `connect` succeeds.
    var eventLoop: EventLoop? {
        box.withLockedValue { $0.channel?.eventLoop }
    }

    /// The event loop group created by `connect`, retained for the local proxy listener.
    /// `nil` until `connect` succeeds.
    var group: EventLoopGroup? {
        box.withLockedValue { $0.group }
    }

    /// Connects and authenticates.
    ///
    /// - Parameters:
    ///   - expectedHostKey: The host key previously stored for this server. Pass `nil`
    ///     only on first use; the call then fails with `TunnelError.unknownHostKey` after
    ///     capturing the key, so the UI can ask the user to confirm the fingerprint.
    ///   - timeout: Maximum time to wait for TCP + SSH handshake + authentication.
    public func connect(expectedHostKey: HostKey?, timeout: TimeAmount = .seconds(20)) async throws -> SSHTunnelInfo {
        guard target.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false else {
            throw TunnelError.invalidConfiguration("SSH 伺服器地址不能空白")
        }
        guard target.port > 0 else {
            throw TunnelError.invalidConfiguration("SSH port 無效")
        }
        if case .password(let password) = credential, password.isEmpty {
            throw TunnelError.invalidConfiguration("密碼不能空白")
        }

        let offer: NIOSSHUserAuthenticationOffer.Offer
        switch credential {
        case .password(let password):
            offer = .password(.init(password: password))
        case .privateKeyPEM(let pem):
            let key = try OpenSSHPrivateKeyParser.privateKey(fromPEM: pem)
            offer = .privateKey(.init(privateKey: key))
        case .privateKeyPEMWithPassphrase(let pem, let passphrase):
            let key = try OpenSSHPrivateKeyParser.privateKey(fromPEM: pem, passphrase: passphrase)
            offer = .privateKey(.init(privateKey: key))
        }

        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let eventLoop = group.next()
        let validator = HostKeyValidator(expected: expectedHostKey)
        let authDelegate = ClientAuthDelegate(username: target.username, offer: offer)
        let authPromise = eventLoop.makePromise(of: Void.self)

        let bootstrap = ClientBootstrap(group: group)
            .channelOption(ChannelOptions.socket(IPPROTO_TCP, TCP_NODELAY), value: 1)
            .channelOption(ChannelOptions.socketOption(.so_keepalive), value: 1)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    let ssh = NIOSSHHandler(
                        role: .client(
                            .init(
                                userAuthDelegate: authDelegate,
                                serverAuthDelegate: validator
                            )
                        ),
                        allocator: channel.allocator,
                        inboundChildChannelInitializer: nil
                    )
                    let sync = channel.pipeline.syncOperations
                    try sync.addHandler(ssh)
                    try sync.addHandler(AuthWaiterHandler(promise: authPromise))
                }
            }

        var connectedChannel: Channel?
        do {
            let channel = try await bootstrap.connect(host: target.host, port: Int(target.port)).get()
            connectedChannel = channel

            // Keep a handle on the TCP channel so we can close it if the deadline fires.
            let deadline = eventLoop.scheduleTask(in: timeout) {
                authPromise.fail(TunnelError.connectionFailed("連線／認證逾時（\(timeout.nanoseconds / 1_000_000_000) 秒）"))
                channel.close(promise: nil)
            }
            defer { deadline.cancel() }

            try await authPromise.futureResult.get()

            guard let hostKey = validator.discovered.withLockedValue({ $0 }) else {
                throw TunnelError.connectionFailed("SSH 握手完成但沒有取得主機金鑰")
            }

            box.withLockedValue { box in
                box.channel = channel
                box.hostKey = hostKey
                box.group = group
            }

            channel.closeFuture.whenComplete { [weak self] _ in
                self?.box.withLockedValue { box in
                    if box.channel === channel {
                        box.channel = nil
                    }
                }
            }

            return SSHTunnelInfo(hostKey: hostKey, connectedAt: Date())
        } catch {
            if let channel = connectedChannel {
                try? await channel.close().get()
            }
            await Self.shutdown(group: group)

            let discovered = validator.discovered.withLockedValue { $0 }
            if let discovered {
                if let expected = expectedHostKey {
                    if expected.fingerprint != discovered.fingerprint {
                        throw TunnelError.hostKeyMismatch(expected: expected, actual: discovered)
                    }
                } else {
                    throw TunnelError.unknownHostKey(discovered)
                }
            }
            if let tunnelError = error as? TunnelError {
                throw tunnelError
            }
            if let channelError = error as? ChannelError, case .connectTimeout = channelError {
                throw TunnelError.connectionFailed("連線 SSH 伺服器逾時")
            }
            throw TunnelError.connectionFailed(error.tunnelDescription())
        }
    }

    /// Opens a `direct-tcpip` channel: asks the SSH server to connect to `host:port`
    /// (resolved from the server's point of view) and returns a raw byte channel.
    ///
    /// - Parameters:
    ///   - host: Destination host name or IP, resolved by the SSH server.
    ///   - port: Destination TCP port.
    ///   - originatorAddress: Informational address sent to sshd.
    ///   - childInitializer: Optional callback to install pipeline handlers before
    ///     any inbound data is processed. Runs on the child channel's event loop.
    public func openTCPChannel(
        host: String,
        port: Int,
        originatorAddress: SocketAddress,
        childInitializer: (@Sendable (Channel) -> EventLoopFuture<Void>)? = nil
    ) -> EventLoopFuture<Channel> {
        guard let channel = box.withLockedValue({ $0.channel }), channel.isActive else {
            return MultiThreadedEventLoopGroup.singleton.next().makeFailedFuture(TunnelError.notConnected)
        }
        let eventLoop = channel.eventLoop
        return eventLoop.flatSubmit {
            do {
                let sshHandler = try channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
                let promise = eventLoop.makePromise(of: Channel.self)
                let directTCPIP = SSHChannelType.DirectTCPIP(
                    targetHost: host,
                    targetPort: port,
                    originatorAddress: originatorAddress
                )
                sshHandler.createChannel(
                    promise,
                    channelType: .directTCPIP(directTCPIP)
                ) { childChannel, channelType in
                    guard case .directTCPIP = channelType else {
                        return childChannel.eventLoop.makeFailedFuture(
                            TunnelError.channelOpenFailed("伺服器開啟了非 direct-tcpip 通道")
                        )
                    }
                    return childChannel.pipeline.addHandler(SSHDataCodec()).flatMap {
                        if let childInitializer {
                            return childInitializer(childChannel)
                        }
                        return childChannel.eventLoop.makeSucceededVoidFuture()
                    }
                }
                return promise.futureResult
            } catch {
                return eventLoop.makeFailedFuture(error)
            }
        }
    }

    /// Closes the SSH connection and releases its event loop thread.
    public func close() async {
        let (channel, group) = box.withLockedValue { box -> (Channel?, MultiThreadedEventLoopGroup?) in
            let result = (box.channel, box.group)
            box.channel = nil
            box.group = nil
            return result
        }
        if let channel {
            try? await channel.close().get()
        }
        if let group {
            await Self.shutdown(group: group)
        }
    }

    static func shutdown(group: EventLoopGroup) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            group.shutdownGracefully { _ in
                continuation.resume()
            }
        }
    }
}

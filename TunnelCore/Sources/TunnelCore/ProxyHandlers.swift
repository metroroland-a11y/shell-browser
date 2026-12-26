import Foundation
import NIOCore
import NIOSSH

/// Converts between SSH child-channel `SSHChannelData` and raw `ByteBuffer`s.
final class SSHDataCodec: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = SSHChannelData

    func handlerAdded(context: ChannelHandlerContext) {
        // Half closure must be enabled on SSH child channels or EOF behaves
        // unexpectedly (see swift-nio-ssh README).
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure { error in
            context.fireErrorCaught(error)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let data = self.unwrapInboundIn(data)
        guard case .channel = data.type, case .byteBuffer(let bytes) = data.data else {
            context.fireErrorCaught(TunnelError.channelOpenFailed("SSH channel sent unexpected data type"))
            return
        }
        context.fireChannelRead(self.wrapInboundOut(bytes))
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let bytes = self.unwrapOutboundIn(data)
        let wrapped = SSHChannelData(type: .channel, data: .byteBuffer(bytes))
        context.write(self.wrapOutboundOut(wrapped), promise: promise)
    }
}

/// Relays data from an SSH direct-tcpip child channel to the local TCP client.
/// Buffers anything that arrives before the proxy has sent its handshake reply,
/// so early server banners are never lost and never overtake the reply.
final class RemoteToLocalRelayHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private let localChannel: Channel
    private var active = false
    private var pending: [ByteBuffer] = []
    private var eofReceived = false

    init(localChannel: Channel) {
        self.localChannel = localChannel
    }

    /// Called on the child channel's event loop once the local side is ready.
    func activate() {
        active = true
        for buffer in pending {
            localChannel.write(NIOAny(buffer), promise: nil)
        }
        pending.removeAll()
        localChannel.flush()
        if eofReceived {
            localChannel.close(mode: .output, promise: nil)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buffer = self.unwrapInboundIn(data)
        if active {
            localChannel.write(NIOAny(buffer), promise: nil)
        } else {
            pending.append(buffer)
        }
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        if active {
            localChannel.flush()
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let channelEvent = event as? ChannelEvent, case .inputClosed = channelEvent {
            if active {
                localChannel.close(mode: .output, promise: nil)
            } else {
                eofReceived = true
            }
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelInactive(context: ChannelHandlerContext) {
        if localChannel.isActive {
            localChannel.close(promise: nil)
        }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if localChannel.isActive {
            localChannel.close(promise: nil)
        }
        context.close(promise: nil)
    }
}

/// One instance per accepted localhost TCP connection.
///
/// Lifecycle:
///  1. Read the proxy handshake (HTTP CONNECT / plain HTTP / SOCKS5).
///  2. Ask `SSHTunnel` to open a `direct-tcpip` channel to the requested destination
///     (after applying hostname aliases such as `grafana.lan -> 127.0.0.1`).
///  3. Reply to the client and splice bytes both ways until either side closes.
final class ProxyConnectionHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private enum WireMode {
        case undecided
        case http
        case socks5
    }

    private enum State {
        case handshake
        case connecting
        case relaying
        case finished
    }

    private enum SocksStage {
        case greeting
        case request
    }

    private let tunnel: SSHTunnel
    private let configuredMode: ProxyMode
    private let aliases: [String: String]
    private let openTimeout: TimeAmount
    private let log: (@Sendable (String) -> Void)?

    private var wireMode: WireMode
    private var state: State = .handshake
    private var socksStage: SocksStage = .greeting
    private var inbound: ByteBuffer
    private var pendingData: ByteBuffer
    private var sshChannel: Channel?
    private weak var localChannel: Channel?

    private var successResponse: Data?
    private var initialPayload: Data?
    private var failureResponse: Data = Data()

    init(
        tunnel: SSHTunnel,
        mode: ProxyMode,
        aliases: [String: String],
        openTimeout: TimeAmount = .seconds(20),
        log: (@Sendable (String) -> Void)? = nil
    ) {
        self.tunnel = tunnel
        self.configuredMode = mode
        self.aliases = aliases
        self.openTimeout = openTimeout
        self.log = log
        self.inbound = ByteBufferAllocator().buffer(capacity: 0)
        self.pendingData = ByteBufferAllocator().buffer(capacity: 0)
        switch mode {
        case .http:
            self.wireMode = .http
        case .socks5:
            self.wireMode = .socks5
        case .auto:
            self.wireMode = .undecided
        }
    }

    // MARK: ChannelInboundHandler

    func handlerAdded(context: ChannelHandlerContext) {
        let remote = context.channel.remoteAddress.map { "\($0)" } ?? "?"
        log?("proxy: incoming local connection from \(remote)")
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = self.unwrapInboundIn(data)
        switch state {
        case .handshake:
            inbound.writeBuffer(&buffer)
            processHandshake(context: context)
        case .connecting:
            pendingData.writeBuffer(&buffer)
        case .relaying:
            if let sshChannel, sshChannel.isActive {
                sshChannel.write(NIOAny(buffer), promise: nil)
            } else {
                context.close(promise: nil)
            }
        case .finished:
            break
        }
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        if state == .relaying {
            sshChannel?.flush()
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let channelEvent = event as? ChannelEvent, case .inputClosed = channelEvent {
            // Client finished sending (half-close): propagate EOF into the SSH channel.
            if state == .relaying, let sshChannel {
                sshChannel.close(mode: .output, promise: nil)
            } else if state == .handshake {
                context.close(promise: nil)
            }
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelInactive(context: ChannelHandlerContext) {
        state = .finished
        if let sshChannel {
            self.sshChannel = nil
            sshChannel.close(promise: nil)
        }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        log?("proxy: connection error: \(error.tunnelDescription())")
        if let sshChannel {
            sshChannel.close(promise: nil)
        }
        context.close(promise: nil)
    }

    // MARK: Handshake

    private func processHandshake(context: ChannelHandlerContext) {
        guard state == .handshake else { return }
        if wireMode == .undecided {
            guard inbound.readableBytes > 0 else { return }
            let first = inbound.getInteger(at: inbound.readerIndex, as: UInt8.self) ?? 0
            wireMode = (first == 0x05) ? .socks5 : .http
        }
        switch wireMode {
        case .http:
            processHTTP(context: context)
        case .socks5:
            processSOCKS(context: context)
        case .undecided:
            break
        }
    }

    private func processHTTP(context: ChannelHandlerContext) {
        guard let headerLength = Self.findHTTPHeaderEnd(in: inbound) else {
            if inbound.readableBytes > 64 * 1024 {
                writeAndClose(context: context, data: Self.httpFailureResponse("431 Request Header Fields Too Large"))
            }
            return
        }
        guard let headBytes = inbound.getBytes(at: inbound.readerIndex, length: headerLength) else {
            writeAndClose(context: context, data: Self.httpFailureResponse("400 Bad Request"))
            return
        }
        inbound.moveReaderIndex(forwardBy: headerLength)
        var remaining = inbound
        inbound = ByteBufferAllocator().buffer(capacity: 0)

        let head = String(decoding: headBytes, as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        guard let firstLine = lines.first else {
            writeAndClose(context: context, data: Self.httpFailureResponse("400 Bad Request"))
            return
        }
        let parts = firstLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count == 3 else {
            writeAndClose(context: context, data: Self.httpFailureResponse("400 Bad Request"))
            return
        }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])
        let version = String(parts[2])
        let headerLines = lines.dropFirst().filter { !$0.isEmpty } // drop request line and trailing empties

        if method == "CONNECT" {
            guard let (host, port) = Self.parseHostPort(target, defaultPort: 443) else {
                writeAndClose(context: context, data: Self.httpFailureResponse("400 Bad Request"))
                return
            }
            let established = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
            startTunnel(
                context: context,
                host: host,
                port: port,
                successResponse: established,
                initialPayload: nil,
                failureResponse: Self.httpFailureResponse("502 Bad Gateway"),
                remaining: remaining
            )
            return
        }

        // Plain HTTP through an HTTP proxy arrives in absolute-form:
        //   GET http://host:port/path?query HTTP/1.1
        // We open the tunnel to host:port and rewrite the request line to origin-form.
        guard let destination = Self.parseAbsoluteHTTPTarget(target) else {
            writeAndClose(context: context, data: Self.httpFailureResponse("400 Bad Request"))
            return
        }
        // One plain-HTTP request per proxy connection: ask the origin to close after
        // the response, so the client opens a fresh proxy connection (possibly for
        // another host) for its next request. This avoids having to parse HTTP
        // response framing just to know where the next proxied request begins.
        // HTTPS is unaffected: CONNECT upgrades the whole connection to a raw tunnel.
        var rewrittenLines: [String] = ["\(method) \(destination.path) \(version)"]
        for line in headerLines {
            let lower = line.lowercased()
            if lower.hasPrefix("proxy-connection:")
                || lower.hasPrefix("proxy-authorization:")
                || lower.hasPrefix("connection:") {
                continue
            }
            rewrittenLines.append(line)
        }
        rewrittenLines.append("Connection: close")
        let rewrittenHead = rewrittenLines.joined(separator: "\r\n") + "\r\n\r\n"
        startTunnel(
            context: context,
            host: destination.host,
            port: destination.port,
            successResponse: nil,
            initialPayload: Data(rewrittenHead.utf8),
            failureResponse: Self.httpFailureResponse("502 Bad Gateway"),
            remaining: remaining
        )
    }

    private func processSOCKS(context: ChannelHandlerContext) {
        while state == .handshake {
            switch socksStage {
            case .greeting:
                guard inbound.readableBytes >= 2 else { return }
                guard let version: UInt8 = inbound.getInteger(at: inbound.readerIndex, as: UInt8.self), version == 5 else {
                    writeAndClose(context: context, data: Data([0x05, 0xFF]))
                    return
                }
                guard let count: UInt8 = inbound.getInteger(at: inbound.readerIndex + 1, as: UInt8.self) else { return }
                let total = 2 + Int(count)
                guard inbound.readableBytes >= total else { return }
                let methods = inbound.getBytes(at: inbound.readerIndex + 2, length: Int(count)) ?? []
                inbound.moveReaderIndex(forwardBy: total)
                guard methods.contains(0x00) else {
                    // Client does not offer "no authentication".
                    writeAndClose(context: context, data: Data([0x05, 0xFF]))
                    return
                }
                let reply = context.channel.allocator.buffer(bytes: [0x05, 0x00])
                context.channel.writeAndFlush(NIOAny(reply), promise: nil)
                socksStage = .request

            case .request:
                guard inbound.readableBytes >= 4 else { return }
                guard let bytes = inbound.getBytes(at: inbound.readerIndex, length: inbound.readableBytes) else { return }
                guard bytes[0] == 0x05 else {
                    writeAndClose(context: context, data: Self.socksReply(0x01))
                    return
                }
                let command = bytes[1]
                let addressType = bytes[3]
                var host: String
                var offset: Int
                switch addressType {
                case 0x01:
                    guard bytes.count >= 4 + 4 + 2 else { return }
                    host = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
                    offset = 8
                case 0x03:
                    guard bytes.count >= 5 else { return }
                    let length = Int(bytes[4])
                    guard bytes.count >= 5 + length + 2 else { return }
                    host = String(decoding: bytes[5..<(5 + length)], as: UTF8.self)
                    offset = 5 + length
                case 0x04:
                    guard bytes.count >= 4 + 16 + 2 else { return }
                    var groups: [String] = []
                    for index in 0..<8 {
                        let base = 4 + index * 2
                        let value = UInt16(bytes[base]) << 8 | UInt16(bytes[base + 1])
                        groups.append(String(value, radix: 16))
                    }
                    host = groups.joined(separator: ":")
                    offset = 20
                default:
                    writeAndClose(context: context, data: Self.socksReply(0x08))
                    return
                }
                guard bytes.count >= offset + 2 else { return }
                let port = Int(UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1]))
                guard command == 0x01 else {
                    // Only CONNECT is supported.
                    writeAndClose(context: context, data: Self.socksReply(0x07))
                    return
                }
                guard !host.isEmpty, (1...65535).contains(port) else {
                    writeAndClose(context: context, data: Self.socksReply(0x01))
                    return
                }
                let total = offset + 2
                inbound.moveReaderIndex(forwardBy: total)
                var remaining = inbound
                inbound = ByteBufferAllocator().buffer(capacity: 0)
                startTunnel(
                    context: context,
                    host: host,
                    port: port,
                    successResponse: Data([0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
                    initialPayload: nil,
                    failureResponse: Data([0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
                    remaining: remaining
                )
                return
            }
        }
    }

    // MARK: Tunnel setup

    private func startTunnel(
        context: ChannelHandlerContext,
        host: String,
        port: Int,
        successResponse: Data?,
        initialPayload: Data?,
        failureResponse: Data,
        remaining: ByteBuffer
    ) {
        state = .connecting
        let localChannel = context.channel
        self.localChannel = localChannel
        self.successResponse = successResponse
        self.initialPayload = initialPayload
        self.failureResponse = failureResponse
        var rest = remaining
        pendingData.writeBuffer(&rest)

        let originator: SocketAddress
        if let remote = localChannel.remoteAddress {
            originator = remote
        } else {
            originator = try! SocketAddress(ipAddress: "127.0.0.1", port: 0)
        }

        let dialHost = Self.mapHost(host, aliases: aliases)
        let relay = RemoteToLocalRelayHandler(localChannel: localChannel)
        log?("proxy: opening direct-tcpip to \(dialHost):\(port) (requested \(host))")

        let future = tunnel.openTCPChannel(
            host: dialHost,
            port: port,
            originatorAddress: originator
        ) { child in
            child.pipeline.addHandler(relay)
        }

        let eventLoop = localChannel.eventLoop
        let timeoutTask = eventLoop.scheduleTask(in: openTimeout) { [weak self] in
            guard let self, self.state == .connecting else { return }
            self.finishOpen(.failure(TunnelError.channelOpenFailed("透過 SSH 連到 \(host):\(port) 逾時")), relay: relay)
        }
        future.whenComplete { [weak self] result in
            if case .failure(let error) = result {
                self?.log?("proxy: openTCPChannel future failed: \(error.tunnelDescription())")
            }
            let work = {
                timeoutTask.cancel()
                self?.finishOpen(result, relay: relay)
            }
            if eventLoop.inEventLoop {
                work()
            } else {
                eventLoop.execute(work)
            }
        }
    }

    private func finishOpen(_ result: Result<Channel, Error>, relay: RemoteToLocalRelayHandler) {
        guard state == .connecting, let localChannel else {
            if case .success(let channel) = result {
                channel.close(promise: nil)
            }
            return
        }

        switch result {
        case .failure(let error):
            state = .finished
            log?("proxy: tunnel open failed: \(error.tunnelDescription())")
            var buffer = localChannel.allocator.buffer(capacity: failureResponse.count)
            buffer.writeBytes(failureResponse)
            localChannel.writeAndFlush(NIOAny(buffer), promise: nil)
            localChannel.close(promise: nil)

        case .success(let child):
            guard localChannel.isActive else {
                state = .finished
                child.close(promise: nil)
                return
            }
            state = .relaying
            sshChannel = child
            log?("proxy: tunnel established")

            if let successResponse, !successResponse.isEmpty {
                var buffer = localChannel.allocator.buffer(capacity: successResponse.count)
                buffer.writeBytes(successResponse)
                localChannel.writeAndFlush(NIOAny(buffer), promise: nil)
            }

            if let initialPayload, !initialPayload.isEmpty {
                var buffer = child.allocator.buffer(capacity: initialPayload.count)
                buffer.writeBytes(initialPayload)
                child.writeAndFlush(NIOAny(buffer), promise: nil)
            }

            if pendingData.readableBytes > 0,
               let bytes = pendingData.getBytes(at: pendingData.readerIndex, length: pendingData.readableBytes) {
                var buffer = child.allocator.buffer(capacity: bytes.count)
                buffer.writeBytes(bytes)
                pendingData.moveReaderIndex(to: pendingData.writerIndex)
                child.writeAndFlush(NIOAny(buffer), promise: nil)
            } else {
                child.flush()
            }

            // Deliver any data the destination sent immediately (e.g. a protocol banner).
            if child.eventLoop.inEventLoop {
                relay.activate()
            } else {
                child.eventLoop.execute {
                    relay.activate()
                }
            }
        }
    }

    private func writeAndClose(context: ChannelHandlerContext, data: Data) {
        state = .finished
        if !data.isEmpty {
            var buffer = context.channel.allocator.buffer(capacity: data.count)
            buffer.writeBytes(data)
            context.channel.writeAndFlush(NIOAny(buffer), promise: nil)
        }
        context.close(promise: nil)
    }

    // MARK: Parsing helpers (also unit-tested)

    /// Returns the number of bytes up to and including the first `\r\n\r\n`,
    /// or `nil` when the header is not complete yet.
    static func findHTTPHeaderEnd(in buffer: ByteBuffer) -> Int? {
        guard let bytes = buffer.getBytes(at: buffer.readerIndex, length: buffer.readableBytes), bytes.count >= 4 else {
            return nil
        }
        var index = 0
        while index + 3 < bytes.count {
            if bytes[index] == 13, bytes[index + 1] == 10, bytes[index + 2] == 13, bytes[index + 3] == 10 {
                return index + 4
            }
            index += 1
        }
        return nil
    }

    /// Parses `host`, `host:port`, `[v6]:port`, optionally with `user@` in front.
    static func parseHostPort(_ authority: String, defaultPort: Int) -> (host: String, port: Int)? {
        var value = authority.trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return nil }
        if let at = value.lastIndex(of: "@") {
            value = String(value[value.index(after: at)...])
        }
        if value.hasPrefix("[") {
            guard let close = value.firstIndex(of: "]") else { return nil }
            let host = String(value[value.index(after: value.startIndex)..<close])
            guard !host.isEmpty else { return nil }
            let rest = value[value.index(after: close)...]
            if rest.hasPrefix(":") {
                guard let port = Int(rest.dropFirst()), (1...65535).contains(port) else { return nil }
                return (host, port)
            }
            guard rest.isEmpty, (1...65535).contains(defaultPort) else { return nil }
            return (host, defaultPort)
        }
        if let colon = value.lastIndex(of: ":") {
            guard value.filter({ $0 == ":" }).count == 1 else { return nil }
            let host = String(value[..<colon])
            let portString = value[value.index(after: colon)...]
            guard !host.isEmpty, let port = Int(portString), (1...65535).contains(port) else { return nil }
            return (host, port)
        }
        guard (1...65535).contains(defaultPort) else { return nil }
        return (value, defaultPort)
    }

    /// Parses an absolute-form plain HTTP request target.
    static func parseAbsoluteHTTPTarget(_ target: String) -> (host: String, port: Int, path: String)? {
        guard let schemeRange = target.range(of: "://") else { return nil }
        let scheme = target[..<schemeRange.lowerBound].lowercased()
        guard scheme == "http" else { return nil }
        let rest = target[schemeRange.upperBound...]
        guard !rest.isEmpty else { return nil }

        let authority: Substring
        let path: String
        if let slash = rest.firstIndex(of: "/") {
            authority = rest[..<slash]
            path = String(rest[slash...])
        } else if let question = rest.firstIndex(of: "?") {
            authority = rest[..<question]
            path = "/" + String(rest[question...])
        } else {
            authority = rest
            path = "/"
        }
        guard let (host, port) = parseHostPort(String(authority), defaultPort: 80) else { return nil }
        return (host, port, path)
    }

    /// Applies user-defined hostname aliases (e.g. `grafana.lan -> 127.0.0.1`).
    /// Only the SSH dial target changes; the HTTP Host header and TLS SNI are untouched.
    static func mapHost(_ host: String, aliases: [String: String]) -> String {
        let normalized = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        for (key, value) in aliases {
            let alias = key.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            if alias == normalized, !value.isEmpty {
                return value
            }
        }
        return host
    }

    static func httpFailureResponse(_ status: String) -> Data {
        Data("HTTP/1.1 \(status)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
    }

    static func socksReply(_ code: UInt8) -> Data {
        Data([0x05, code, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    }
}

import Foundation
import NIOCore
import NIOPosix
import NIOSSH

/// Result of running a command on the SSH server via an SSH `session` channel.
public struct SSHCommandResult: Sendable, Equatable {
    public let exitStatus: Int
    public let stdout: String
    public let stderr: String

    public init(exitStatus: Int, stdout: String, stderr: String) {
        self.exitStatus = exitStatus
        self.stdout = stdout
        self.stderr = stderr
    }
}

/// Handles one `exec` request on an SSH session channel.
final class SSHExecHandler: ChannelDuplexHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = Never
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = SSHChannelData

    private let command: String
    private let promise: EventLoopPromise<SSHCommandResult>
    private var stdout = Data()
    private var stderr = Data()
    private var exitStatus: Int?
    private var completed = false

    init(command: String, promise: EventLoopPromise<SSHCommandResult>) {
        self.command = command
        self.promise = promise
    }

    func handlerAdded(context: ChannelHandlerContext) {
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure { error in
            context.fireErrorCaught(error)
        }
    }

    func channelActive(context: ChannelHandlerContext) {
        let request = SSHChannelRequestEvent.ExecRequest(command: command, wantReply: true)
        context.triggerUserOutboundEvent(request, promise: nil)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let value = self.unwrapInboundIn(data)
        guard case .byteBuffer(var bytes) = value.data else { return }
        let chunk = bytes.readBytes(length: bytes.readableBytes) ?? []
        if value.type == .stdErr {
            stderr.append(contentsOf: chunk)
        } else {
            stdout.append(contentsOf: chunk)
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let status = event as? SSHChannelRequestEvent.ExitStatus {
            exitStatus = status.exitStatus
            return
        }
        context.fireUserInboundEventTriggered(event)
    }

    func channelInactive(context: ChannelHandlerContext) {
        finish(status: exitStatus ?? -1)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if !completed {
            completed = true
            promise.fail(error)
        }
        context.close(promise: nil)
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        finish(status: exitStatus ?? -1)
    }

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        let bytes = self.unwrapOutboundIn(data)
        context.write(self.wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(bytes))), promise: promise)
    }

    private func finish(status: Int) {
        guard !completed else { return }
        completed = true
        promise.succeed(
            SSHCommandResult(
                exitStatus: status,
                stdout: String(decoding: stdout, as: UTF8.self),
                stderr: String(decoding: stderr, as: UTF8.self)
            )
        )
    }
}

extension SSHTunnel {
    /// Opens an SSH `session` channel and runs `command` through the server's shell.
    /// Collects stdout/stderr and the remote exit status.
    public func exec(command: String, timeout: TimeAmount = .seconds(20)) -> EventLoopFuture<SSHCommandResult> {
        guard let channel = box.withLockedValue({ $0.channel }), channel.isActive else {
            return MultiThreadedEventLoopGroup.singleton.next().makeFailedFuture(TunnelError.notConnected)
        }
        let eventLoop = channel.eventLoop
        return eventLoop.flatSubmit {
            do {
                let sshHandler = try channel.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
                let resultPromise = eventLoop.makePromise(of: SSHCommandResult.self)
                let childPromise = eventLoop.makePromise(of: Channel.self)
                sshHandler.createChannel(childPromise, channelType: .session) { childChannel, channelType in
                    guard channelType == .session else {
                        return childChannel.eventLoop.makeFailedFuture(
                            TunnelError.channelOpenFailed("伺服器開啟了非 session 通道")
                        )
                    }
                    return childChannel.pipeline.addHandler(SSHExecHandler(command: command, promise: resultPromise))
                }
                childPromise.futureResult.whenFailure { error in
                    resultPromise.fail(error)
                }
                let timeoutTask = eventLoop.scheduleTask(in: timeout) {
                    resultPromise.fail(TunnelError.connectionFailed("SSH 指令執行逾時"))
                    childPromise.futureResult.whenSuccess { child in
                        child.close(promise: nil)
                    }
                }
                resultPromise.futureResult.whenComplete { _ in
                    timeoutTask.cancel()
                }
                return resultPromise.futureResult
            } catch {
                return eventLoop.makeFailedFuture(error)
            }
        }
    }

    /// Async convenience wrapper for `exec(command:timeout:)`.
    public func runCommand(_ command: String, timeout: TimeAmount = .seconds(20)) async throws -> SSHCommandResult {
        try await exec(command: command, timeout: timeout).get()
    }
}

extension OpenSSHKeyGenerator {
    /// Shell command that appends `publicKeyLine` to `~/.ssh/authorized_keys` on the
    /// remote server (idempotent: prints `ALREADY_PRESENT` if the exact line exists,
    /// otherwise appends it and prints `INSTALLED`).
    public static func authorizedKeysInstallCommand(publicKeyLine: String) -> String {
        let key = publicKeyLine.trimmingCharacters(in: .whitespacesAndNewlines)
        let script = """
        umask 077
        mkdir -p "$HOME/.ssh"
        chmod 700 "$HOME/.ssh"
        touch "$HOME/.ssh/authorized_keys"
        chmod 600 "$HOME/.ssh/authorized_keys"
        KEY=\(shellSingleQuote(key))
        if grep -qxF "$KEY" "$HOME/.ssh/authorized_keys" 2>/dev/null; then
          echo ALREADY_PRESENT
        else
          printf '%s\\n' "$KEY" >> "$HOME/.ssh/authorized_keys"
          echo INSTALLED
        fi
        """
        return "sh -c " + shellSingleQuote(script)
    }

    static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

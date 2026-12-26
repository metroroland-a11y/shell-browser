import Foundation
import Dispatch
import TunnelCore

struct CLIOptions {
    var host = ""
    var port: UInt16 = 22
    var user = ""
    var password: String?
    var keyFile: String?
    var expectedFingerprint: String?
    var mode: ProxyMode = .http
    var proxyPort: UInt16 = 0
    var aliases: [String: String] = [:]
    var verbose = false
    var execCommand: String?
}

func usage() -> String {
    """
    tunnelcore-cli — SSH local proxy for testing / headless use

    --host <ip/hostname>            SSH server address (required)
    --port <port>                   SSH port (default 22)
    --user <username>               SSH username (required)
    --password <password>           Password authentication
    --key-file <path>               Unencrypted private key file (Ed25519 / RSA)
    --expect-fingerprint <SHA256:…> Pin the server host key. Omit on first run to print it.
    --mode http|socks5              Loopback proxy protocol (default http)
    --proxy-port <port>             Loopback port (default: random)
    --alias from=to                 Map a hostname to another dial target (repeatable)
    --verbose                       Log proxy/channel errors to stderr
    --exec <command>                Run one command on the SSH server and exit
    """
}

func parseArguments(_ arguments: [String]) throws -> CLIOptions {
    var options = CLIOptions()
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        func nextValue() throws -> String {
            guard index + 1 < arguments.count else {
                throw TunnelError.invalidConfiguration("缺少參數值：\(argument)")
            }
            index += 1
            return arguments[index]
        }
        switch argument {
        case "--host":
            options.host = try nextValue()
        case "--port":
            guard let value = UInt16(try nextValue()) else {
                throw TunnelError.invalidConfiguration("--port 無效")
            }
            options.port = value
        case "--user":
            options.user = try nextValue()
        case "--password":
            options.password = try nextValue()
        case "--key-file":
            options.keyFile = try nextValue()
        case "--expect-fingerprint":
            options.expectedFingerprint = try nextValue()
        case "--mode":
            let raw = try nextValue()
            guard let mode = ProxyMode(rawValue: raw), mode != .auto else {
                throw TunnelError.invalidConfiguration("--mode 只支援 http 或 socks5")
            }
            options.mode = mode
        case "--proxy-port":
            guard let value = UInt16(try nextValue()) else {
                throw TunnelError.invalidConfiguration("--proxy-port 無效")
            }
            options.proxyPort = value
        case "--alias":
            let raw = try nextValue()
            let parts = raw.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else {
                throw TunnelError.invalidConfiguration("--alias 格式要係 from=to")
            }
            options.aliases[parts[0]] = parts[1]
        case "--verbose":
            options.verbose = true
        case "--exec":
            options.execCommand = try nextValue()
        case "--help", "-h":
            print(usage())
            exit(0)
        default:
            throw TunnelError.invalidConfiguration("唔認得參數：\(argument)")
        }
        index += 1
    }
    guard !options.host.isEmpty, !options.user.isEmpty else {
        throw TunnelError.invalidConfiguration("需要 --host 同 --user\n\n\(usage())")
    }
    guard (options.password == nil) != (options.keyFile == nil) else {
        throw TunnelError.invalidConfiguration("要提供 --password 或 --key-file（二選一）")
    }
    return options
}

func readKey(_ path: String) throws -> String {
    let expanded = (path as NSString).expandingTildeInPath
    do {
        return try String(contentsOfFile: expanded, encoding: .utf8)
    } catch {
        throw TunnelError.invalidConfiguration("讀取私鑰檔失敗：\(error.localizedDescription)")
    }
}

func run() async {
    let options: CLIOptions
    do {
        options = try parseArguments(Array(CommandLine.arguments.dropFirst()))
    } catch {
        FileHandle.standardError.write(Data("錯誤：\(error.tunnelDescription())\n".utf8))
        exit(64)
    }

    let credential: SSHCredential
    do {
        if let password = options.password {
            credential = .password(password)
        } else if let keyFile = options.keyFile {
            credential = .privateKeyPEM(try readKey(keyFile))
        } else {
            throw TunnelError.invalidConfiguration("需要密碼或私鑰")
        }
    } catch {
        FileHandle.standardError.write(Data("錯誤：\(error.tunnelDescription())\n".utf8))
        exit(64)
    }

    let target = SSHTarget(host: options.host, port: options.port, username: options.user)
    let logger: (@Sendable (String) -> Void)?
    if options.verbose {
        logger = { message in
            FileHandle.standardError.write(Data("[log] \(message)\n".utf8))
        }
    } else {
        logger = nil
    }

    let session = TunnelSession(target: target, credential: credential)

    func attempt(expected: HostKey?) async -> UInt16? {
        do {
            let port = try await session.start(
                expectedHostKey: expected,
                proxyMode: options.mode,
                aliases: options.aliases,
                preferredProxyPort: options.proxyPort,
                log: logger
            )
            return port
        } catch let error as TunnelError {
            switch error {
            case .unknownHostKey(let key):
                print("HOSTKEY \(key.fingerprint) \(key.algorithm) \(key.openSSHKey)")
                fflush(stdout)
                exit(2)
            case .hostKeyMismatch(let expectedKey, let actual):
                FileHandle.standardError.write(Data("""
                HOSTKEY_MISMATCH expected=\(expectedKey.fingerprint) actual=\(actual.fingerprint)
                \(actual.openSSHKey)

                """.utf8))
                exit(3)
            default:
                FileHandle.standardError.write(Data("錯誤：\(error.tunnelDescription())\n".utf8))
                exit(1)
            }
        } catch {
            FileHandle.standardError.write(Data("錯誤：\(error.tunnelDescription())\n".utf8))
            exit(1)
        }
    }

    var port: UInt16?
    if let fingerprint = options.expectedFingerprint {
        // Fingerprint is enough to pin; algorithm/openSSHKey are informational.
        let expected = HostKey(algorithm: "pinned", fingerprint: fingerprint, openSSHKey: "")
        port = await attempt(expected: expected)
    } else {
        port = await attempt(expected: nil)
    }

    guard let proxyPort = port else {
        exit(1)
    }

    if let execCommand = options.execCommand {
        do {
            let result = try await session.runCommand(execCommand)
            print("EXIT \(result.exitStatus)")
            print("STDOUT \(result.stdout)")
            print("STDERR \(result.stderr)")
            await session.stop()
            exit(result.exitStatus >= 0 && result.exitStatus < 256 ? Int32(result.exitStatus) : 1)
        } catch {
            FileHandle.standardError.write(Data("錯誤：\(error.tunnelDescription())\n".utf8))
            await session.stop()
            exit(1)
        }
    }

    // Machine-readable line for scripts, then keep running until killed.
    print("READY 127.0.0.1:\(proxyPort)")
    fflush(stdout)

    let queue = DispatchQueue(label: "tunnelcore-cli.signals")
    var sources: [DispatchSourceSignal] = []
    for signalNumber in [SIGINT, SIGTERM] {
        signal(signalNumber, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: signalNumber, queue: queue)
        source.setEventHandler {
            Task {
                await session.stop()
                exit(0)
            }
        }
        source.resume()
        sources.append(source)
    }

    while true {
        try? await Task.sleep(nanoseconds: 3_600_000_000_000)
    }
}

await run()

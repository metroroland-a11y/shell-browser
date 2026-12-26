import XCTest
@testable import TunnelCore

final class ExecCommandTests: XCTestCase {

    private func runShell(_ command: String, home: URL) throws -> (status: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command]
        var environment = ProcessInfo.processInfo.environment
        environment["HOME"] = home.path
        process.environment = environment
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        process.standardInput = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        let stdout = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let stderr = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return (process.terminationStatus, stdout, stderr)
    }

    func testAuthorizedKeysInstallCommandIsIdempotentAndQuotesComments() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("exec-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }

        let keyLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test's comment"
        let command = OpenSSHKeyGenerator.authorizedKeysInstallCommand(publicKeyLine: keyLine)

        let first = try runShell(command, home: home)
        XCTAssertEqual(first.status, 0, first.stderr)
        XCTAssertEqual(first.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "INSTALLED")

        let authPath = home.appendingPathComponent(".ssh/authorized_keys")
        let contents = try String(contentsOf: authPath, encoding: .utf8)
        XCTAssertEqual(contents, keyLine + "\n")
        let permissions = try FileManager.default.attributesOfItem(atPath: authPath.path)[.posixPermissions] as? Int
        XCTAssertEqual(permissions, 0o600)
        let dirPermissions = try FileManager.default.attributesOfItem(atPath: home.appendingPathComponent(".ssh").path)[.posixPermissions] as? Int
        XCTAssertEqual(dirPermissions, 0o700)

        let second = try runShell(command, home: home)
        XCTAssertEqual(second.status, 0, second.stderr)
        XCTAssertEqual(second.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "ALREADY_PRESENT")
        XCTAssertEqual(try String(contentsOf: authPath, encoding: .utf8), keyLine + "\n")
    }
}

import XCTest
import NIOSSH
@testable import TunnelCore

final class KeyGeneratorTests: XCTestCase {

    func testGeneratedEd25519KeyRoundTripsAndMatchesOpenSSH() throws {
        let generated = OpenSSHKeyGenerator.generateEd25519(comment: "unit-test comment")
        XCTAssertTrue(generated.privateKeyPEM.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        XCTAssertTrue(generated.privateKeyPEM.contains("-----END OPENSSH PRIVATE KEY-----"))
        XCTAssertTrue(generated.publicKeyOpenSSH.hasPrefix("ssh-ed25519 "))
        XCTAssertTrue(generated.publicKeyOpenSSH.hasSuffix(" unit-test comment"))
        XCTAssertTrue(generated.fingerprint.hasPrefix("SHA256:"))

        // Our own parser accepts it and derives the same public key blob.
        let parsed = try OpenSSHPrivateKeyParser.privateKey(fromPEM: generated.privateKeyPEM)
        let derivedLine = String(openSSHPublicKey: parsed.publicKey)
        let expectedBlobPart = generated.publicKeyOpenSSH
            .split(separator: " ")
            .prefix(2)
            .joined(separator: " ")
        XCTAssertEqual(derivedLine, expectedBlobPart)
        XCTAssertEqual(OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: generated.privateKeyPEM), expectedBlobPart)

        // The fingerprint matches a HostKey built from the public key.
        let hostKey = HostKey(publicKey: parsed.publicKey)
        XCTAssertEqual(hostKey.fingerprint, generated.fingerprint)

        // OpenSSH's ssh-keygen must accept the private key file as-is.
        let keyURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("tunnelcore-test-\(UUID().uuidString)")
        try generated.privateKeyPEM.write(to: keyURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)
        defer { try? FileManager.default.removeItem(at: keyURL) }

        let sshKeygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygen) else {
            throw XCTSkip("ssh-keygen not available in this environment")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: sshKeygen)
        process.arguments = ["-y", "-f", keyURL.path]
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        try process.run()
        process.waitUntilExit()
        let stdout = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let stderr = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertEqual(process.terminationStatus, 0, "ssh-keygen rejected generated key: \(stderr)")
        // `ssh-keygen -y` prints "ssh-ed25519 AAAA... <comment from the private key>".
        XCTAssertEqual(stdout, generated.publicKeyOpenSSH)
    }

    func testTwoGeneratedKeysDiffer() {
        let first = OpenSSHKeyGenerator.generateEd25519()
        let second = OpenSSHKeyGenerator.generateEd25519()
        XCTAssertNotEqual(first.privateKeyPEM, second.privateKeyPEM)
        XCTAssertNotEqual(first.publicKeyOpenSSH, second.publicKeyOpenSSH)
        XCTAssertNotEqual(first.fingerprint, second.fingerprint)
    }

    func testPublicKeyDerivationRejectsGarbage() {
        XCTAssertNil(OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: "not a key"))
        XCTAssertNil(OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: ""))
    }
}

import XCTest
import NIOSSH
@testable import TunnelCore

final class EncryptedKeyTests: XCTestCase {

    private func hex(_ string: String) -> [UInt8] {
        var bytes: [UInt8] = []
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            bytes.append(UInt8(string[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }

    func testAESBlockVectors() throws {
        // FIPS-197 C.1 (AES-128)
        let aes128 = try XCTUnwrap(AESBlockCipher(key: hex("000102030405060708090a0b0c0d0e0f")))
        let pt = hex("00112233445566778899aabbccddeeff")
        let ct128 = aes128.encryptBlock(pt)
        XCTAssertEqual(ct128, hex("69c4e0d86a7b0430d8cdb78070b4c55a"))
        XCTAssertEqual(aes128.decryptBlock(ct128), pt)

        // FIPS-197 C.3 (AES-256)
        let aes256 = try XCTUnwrap(AESBlockCipher(key: hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")))
        let ct256 = aes256.encryptBlock(pt)
        XCTAssertEqual(ct256, hex("8ea2b7ca516745bfeafc49904b496089"))
        XCTAssertEqual(aes256.decryptBlock(ct256), pt)
    }

    func testAESCTRMatchesNISTVector() throws {
        // NIST SP 800-38A F.5.1 CTR-AES128.Encrypt (first block)
        let cipher = try XCTUnwrap(OpenSSHKeyCipher.named("aes128-ctr"))
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c")
        let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        let plaintext = hex("6bc1bee22e409f96e93d7e117393172a")
        let ciphertext = try XCTUnwrap(cipher.encrypt(plaintext, key: key, iv: iv))
        XCTAssertEqual(ciphertext, hex("874d6191b620e3261bef6864990db6ce"))
        XCTAssertEqual(cipher.decrypt(ciphertext, key: key, iv: iv), plaintext)
    }

    private func runSSHKeygen(_ arguments: [String]) throws -> (status: Int32, stdout: String, stderr: String) {
        let sshKeygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygen) else {
            throw XCTSkip("ssh-keygen not available")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: sshKeygen)
        process.arguments = arguments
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

    func testGeneratedEncryptedKeyAcceptedByOpenSSH() throws {
        let passphrase = "correct horse battery staple"
        let generated = try OpenSSHKeyGenerator.generateEd25519(comment: "enc unit test", passphrase: passphrase)
        XCTAssertTrue(OpenSSHKeyGenerator.isEncryptedPrivateKey(generated.privateKeyPEM))
        XCTAssertTrue(OpenSSHKeyGenerator.isSupportedPrivateKeyPEM(generated.privateKeyPEM))
        XCTAssertTrue(generated.privateKeyPEM.contains("OPENSSH PRIVATE KEY"))

        // Parser without passphrase -> required, wrong -> incorrect.
        XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: generated.privateKeyPEM)) { error in
            guard case TunnelError.passphraseRequired = error else {
                return XCTFail("Expected passphraseRequired, got \(error)")
            }
        }
        XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: generated.privateKeyPEM, passphrase: "wrong")) { error in
            guard case TunnelError.passphraseIncorrect = error else {
                return XCTFail("Expected passphraseIncorrect, got \(error)")
            }
        }
        XCTAssertNil(OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: generated.privateKeyPEM))
        XCTAssertNil(OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: generated.privateKeyPEM, passphrase: "wrong"))

        let parsed = try OpenSSHPrivateKeyParser.privateKey(fromPEM: generated.privateKeyPEM, passphrase: passphrase)
        let expectedBlobPart = generated.publicKeyOpenSSH.split(separator: " ").prefix(2).joined(separator: " ")
        XCTAssertEqual(String(openSSHPublicKey: parsed.publicKey), expectedBlobPart)
        XCTAssertEqual(
            OpenSSHKeyGenerator.publicKeyOpenSSH(fromPrivateKeyPEM: generated.privateKeyPEM, passphrase: passphrase),
            expectedBlobPart
        )

        // ssh-keygen must unlock it with the right passphrase only.
        let keyURL = FileManager.default.temporaryDirectory.appendingPathComponent("enc-\(UUID().uuidString)")
        try generated.privateKeyPEM.write(to: keyURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)
        defer { try? FileManager.default.removeItem(at: keyURL) }

        let good = try runSSHKeygen(["-y", "-P", passphrase, "-f", keyURL.path])
        XCTAssertEqual(good.status, 0, "ssh-keygen rejected encrypted key: \(good.stderr)")
        XCTAssertEqual(good.stdout.trimmingCharacters(in: .whitespacesAndNewlines), generated.publicKeyOpenSSH)

        let bad = try runSSHKeygen(["-y", "-P", "wrong", "-f", keyURL.path])
        XCTAssertNotEqual(bad.status, 0)
    }

    func testParsesSSHKeygenEncryptedKeys() throws {
        let sshKeygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: sshKeygen) else {
            throw XCTSkip("ssh-keygen not available")
        }
        let passphrase = "p@ss phrase 123"
        let cases: [(name: String, arguments: [String])] = [
            ("ed25519-default-aes256-ctr", ["-t", "ed25519"]),
            ("ed25519-aes256-cbc", ["-t", "ed25519", "-Z", "aes256-cbc"]),
            ("ed25519-aes128-ctr", ["-t", "ed25519", "-Z", "aes128-ctr"]),
            ("rsa-default-aes256-ctr", ["-t", "rsa", "-b", "2048"]),
        ]
        for testCase in cases {
            let keyURL = FileManager.default.temporaryDirectory.appendingPathComponent("sshkeygen-\(UUID().uuidString)")
            let generated = try runSSHKeygen(["-q", "-N", passphrase, "-C", "made-by-ssh-keygen", "-f", keyURL.path] + testCase.arguments)
            guard generated.status == 0 else {
                // Some older ssh-keygen builds may not support -Z; skip that cipher case.
                if testCase.arguments.contains("-Z") { continue }
                XCTFail("ssh-keygen failed for \(testCase.name): \(generated.stderr)")
                continue
            }
            defer { try? FileManager.default.removeItem(at: keyURL) }
            let pem = try String(contentsOf: keyURL, encoding: .utf8)

            XCTAssertTrue(OpenSSHKeyGenerator.isEncryptedPrivateKey(pem), testCase.name)
            XCTAssertTrue(OpenSSHKeyGenerator.isSupportedPrivateKeyPEM(pem), testCase.name)

            XCTAssertThrowsError(try OpenSSHPrivateKeyParser.privateKey(fromPEM: pem, passphrase: "wrong")) { error in
                guard case TunnelError.passphraseIncorrect = error else {
                    return XCTFail("\(testCase.name): expected passphraseIncorrect, got \(error)")
                }
            }
            let key = try OpenSSHPrivateKeyParser.privateKey(fromPEM: pem, passphrase: passphrase)
            let derived = String(openSSHPublicKey: key.publicKey)
                .split(separator: " ").prefix(2).joined(separator: " ")
            let expected = try runSSHKeygen(["-y", "-P", passphrase, "-f", keyURL.path])
            XCTAssertEqual(expected.status, 0, testCase.name)
            let expectedBlob = expected.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                .split(separator: " ").prefix(2).joined(separator: " ")
            XCTAssertEqual(derived, expectedBlob, testCase.name)
        }
    }
}

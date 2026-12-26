import Foundation
import Crypto
import CTunnelBcrypt

private enum BcryptBootstrap {
    /// Provides SHA-512 to the vendored OpenBSD bcrypt_pbkdf C code and initialises it once.
    static let configure: Bool = {
        citadel_set_crypto_hash_sha512 { output, input, inputLength in
            guard let output, let input else { return }
            let data = Data(bytes: input, count: Int(inputLength))
            let digest = SHA512.hash(data: data)
            digest.withUnsafeBytes { raw in
                if let source = raw.bindMemory(to: UInt8.self).baseAddress {
                    output.update(from: source, count: 64)
                }
            }
        }
        return true
    }()
}

enum BcryptKDFError: Error, LocalizedError {
    case failed

    var errorDescription: String? {
        "bcrypt_pbkdf 金鑰衍生失敗"
    }
}

/// Swift wrapper around OpenBSD's bcrypt_pbkdf (the KDF used by OpenSSH private keys).
enum BcryptKDF {
    static func derive(passphrase: String, salt: [UInt8], rounds: UInt32, keyLength: Int) throws -> [UInt8] {
        _ = BcryptBootstrap.configure
        let password = Array(passphrase.utf8)
        guard !password.isEmpty, !salt.isEmpty, keyLength > 0, rounds >= 1 else {
            throw BcryptKDFError.failed
        }
        var output = [UInt8](repeating: 0, count: keyLength)
        let result: Int32 = password.withUnsafeBufferPointer { passwordBuffer in
            salt.withUnsafeBufferPointer { saltBuffer in
                output.withUnsafeMutableBufferPointer { outputBuffer in
                    citadel_bcrypt_pbkdf(
                        passwordBuffer.baseAddress,
                        passwordBuffer.count,
                        saltBuffer.baseAddress,
                        saltBuffer.count,
                        outputBuffer.baseAddress,
                        outputBuffer.count,
                        rounds
                    )
                }
            }
        }
        guard result == 0 else {
            throw BcryptKDFError.failed
        }
        return output
    }
}

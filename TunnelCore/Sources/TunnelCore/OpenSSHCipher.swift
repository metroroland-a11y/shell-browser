import Foundation

/// AES block cipher (128/192/256) implemented in pure Swift so encrypted OpenSSH
/// private keys can be handled identically on iOS and Linux without platform crypto
/// APIs. Only used for small buffers (SSH private key sections), not bulk traffic.
struct AESBlockCipher {
    private let roundKeys: [UInt32]
    private let rounds: Int

    private static let sbox: [UInt8] = [
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ]

    private static let invSbox: [UInt8] = {
        var inverse = [UInt8](repeating: 0, count: 256)
        for index in 0..<256 {
            inverse[Int(sbox[index])] = UInt8(index)
        }
        return inverse
    }()

    private static let rcon: [UInt8] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

    init?(key: [UInt8]) {
        switch key.count {
        case 16: self.rounds = 10
        case 24: self.rounds = 12
        case 32: self.rounds = 14
        default: return nil
        }
        let nk = key.count / 4
        var words = [UInt32](repeating: 0, count: 4 * (rounds + 1))
        for index in 0..<nk {
            let base = index * 4
            words[index] = (UInt32(key[base]) << 24)
                | (UInt32(key[base + 1]) << 16)
                | (UInt32(key[base + 2]) << 8)
                | UInt32(key[base + 3])
        }
        for index in nk..<words.count {
            var temp = words[index - 1]
            if index % nk == 0 {
                temp = Self.subWord(Self.rotWord(temp)) ^ (UInt32(Self.rcon[index / nk]) << 24)
            } else if nk > 6 && index % nk == 4 {
                temp = Self.subWord(temp)
            }
            words[index] = words[index - nk] ^ temp
        }
        self.roundKeys = words
    }

    private static func rotWord(_ word: UInt32) -> UInt32 {
        (word << 8) | (word >> 24)
    }

    private static func subWord(_ word: UInt32) -> UInt32 {
        let b0 = UInt32(sbox[Int((word >> 24) & 0xff)])
        let b1 = UInt32(sbox[Int((word >> 16) & 0xff)])
        let b2 = UInt32(sbox[Int((word >> 8) & 0xff)])
        let b3 = UInt32(sbox[Int(word & 0xff)])
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    private static func xtime(_ value: UInt8) -> UInt8 {
        let shifted = value &<< 1
        return shifted ^ ((value & 0x80) != 0 ? 0x1b : 0)
    }

    private func addRoundKey(_ state: inout [UInt8], round: Int) {
        for column in 0..<4 {
            let word = roundKeys[round * 4 + column]
            let base = column * 4
            state[base] ^= UInt8((word >> 24) & 0xff)
            state[base + 1] ^= UInt8((word >> 16) & 0xff)
            state[base + 2] ^= UInt8((word >> 8) & 0xff)
            state[base + 3] ^= UInt8(word & 0xff)
        }
    }

    private func shiftRows(_ state: inout [UInt8], inverse: Bool) {
        var copy = state
        for row in 0..<4 {
            for column in 0..<4 {
                let sourceColumn: Int
                if inverse {
                    sourceColumn = (column - row + 4) % 4
                } else {
                    sourceColumn = (column + row) % 4
                }
                copy[column * 4 + row] = state[sourceColumn * 4 + row]
            }
        }
        state = copy
    }

    private func mixColumns(_ state: inout [UInt8]) {
        for column in 0..<4 {
            let base = column * 4
            let a0 = state[base], a1 = state[base + 1], a2 = state[base + 2], a3 = state[base + 3]
            let t = a0 ^ a1 ^ a2 ^ a3
            state[base] = a0 ^ t ^ Self.xtime(a0 ^ a1)
            state[base + 1] = a1 ^ t ^ Self.xtime(a1 ^ a2)
            state[base + 2] = a2 ^ t ^ Self.xtime(a2 ^ a3)
            state[base + 3] = a3 ^ t ^ Self.xtime(a3 ^ a0)
        }
    }

    private func invMixColumns(_ state: inout [UInt8]) {
        for column in 0..<4 {
            let base = column * 4
            var a0 = state[base], a1 = state[base + 1], a2 = state[base + 2], a3 = state[base + 3]
            let u = Self.xtime(Self.xtime(a0 ^ a2))
            let v = Self.xtime(Self.xtime(a1 ^ a3))
            a0 ^= u; a1 ^= v; a2 ^= u; a3 ^= v
            let t = a0 ^ a1 ^ a2 ^ a3
            state[base] = a0 ^ t ^ Self.xtime(a0 ^ a1)
            state[base + 1] = a1 ^ t ^ Self.xtime(a1 ^ a2)
            state[base + 2] = a2 ^ t ^ Self.xtime(a2 ^ a3)
            state[base + 3] = a3 ^ t ^ Self.xtime(a3 ^ a0)
        }
    }

    func encryptBlock(_ input: [UInt8]) -> [UInt8] {
        precondition(input.count == 16)
        var state = input
        addRoundKey(&state, round: 0)
        for round in 1..<rounds {
            for index in 0..<16 { state[index] = Self.sbox[Int(state[index])] }
            shiftRows(&state, inverse: false)
            mixColumns(&state)
            addRoundKey(&state, round: round)
        }
        for index in 0..<16 { state[index] = Self.sbox[Int(state[index])] }
        shiftRows(&state, inverse: false)
        addRoundKey(&state, round: rounds)
        return state
    }

    func decryptBlock(_ input: [UInt8]) -> [UInt8] {
        precondition(input.count == 16)
        var state = input
        addRoundKey(&state, round: rounds)
        for round in stride(from: rounds - 1, through: 1, by: -1) {
            shiftRows(&state, inverse: true)
            for index in 0..<16 { state[index] = Self.invSbox[Int(state[index])] }
            addRoundKey(&state, round: round)
            invMixColumns(&state)
        }
        shiftRows(&state, inverse: true)
        for index in 0..<16 { state[index] = Self.invSbox[Int(state[index])] }
        addRoundKey(&state, round: 0)
        return state
    }
}

/// Cipher + mode combinations used to encrypt OpenSSH private key files.
struct OpenSSHKeyCipher {
    enum Mode {
        case ctr
        case cbc
    }

    let name: String
    let mode: Mode
    let keyLength: Int
    let ivLength = 16
    let blockSize = 16

    static func named(_ name: String) -> OpenSSHKeyCipher? {
        switch name {
        case "aes256-ctr": return OpenSSHKeyCipher(name: name, mode: .ctr, keyLength: 32)
        case "aes192-ctr": return OpenSSHKeyCipher(name: name, mode: .ctr, keyLength: 24)
        case "aes128-ctr": return OpenSSHKeyCipher(name: name, mode: .ctr, keyLength: 16)
        case "aes256-cbc": return OpenSSHKeyCipher(name: name, mode: .cbc, keyLength: 32)
        case "aes192-cbc": return OpenSSHKeyCipher(name: name, mode: .cbc, keyLength: 24)
        case "aes128-cbc": return OpenSSHKeyCipher(name: name, mode: .cbc, keyLength: 16)
        default: return nil
        }
    }

    func encrypt(_ plaintext: [UInt8], key: [UInt8], iv: [UInt8]) -> [UInt8]? {
        guard key.count == keyLength, iv.count == ivLength, let cipher = AESBlockCipher(key: key) else { return nil }
        switch mode {
        case .ctr:
            return Self.ctrCrypt(plaintext, cipher: cipher, counter: iv)
        case .cbc:
            guard plaintext.count % blockSize == 0 else { return nil }
            var output = [UInt8]()
            output.reserveCapacity(plaintext.count)
            var previous = iv
            var offset = 0
            while offset < plaintext.count {
                var block = Array(plaintext[offset..<(offset + blockSize)])
                for index in 0..<blockSize { block[index] ^= previous[index] }
                let encrypted = cipher.encryptBlock(block)
                output.append(contentsOf: encrypted)
                previous = encrypted
                offset += blockSize
            }
            return output
        }
    }

    func decrypt(_ ciphertext: [UInt8], key: [UInt8], iv: [UInt8]) -> [UInt8]? {
        guard key.count == keyLength, iv.count == ivLength, let cipher = AESBlockCipher(key: key) else { return nil }
        switch mode {
        case .ctr:
            return Self.ctrCrypt(ciphertext, cipher: cipher, counter: iv)
        case .cbc:
            guard ciphertext.count % blockSize == 0 else { return nil }
            var output = [UInt8]()
            output.reserveCapacity(ciphertext.count)
            var previous = iv
            var offset = 0
            while offset < ciphertext.count {
                let block = Array(ciphertext[offset..<(offset + blockSize)])
                var decrypted = cipher.decryptBlock(block)
                for index in 0..<blockSize { decrypted[index] ^= previous[index] }
                output.append(contentsOf: decrypted)
                previous = block
                offset += blockSize
            }
            return output
        }
    }

    private static func ctrCrypt(_ input: [UInt8], cipher: AESBlockCipher, counter initialCounter: [UInt8]) -> [UInt8] {
        var counter = initialCounter
        var output = [UInt8]()
        output.reserveCapacity(input.count)
        var offset = 0
        while offset < input.count {
            let keystream = cipher.encryptBlock(counter)
            let chunk = min(16, input.count - offset)
            for index in 0..<chunk {
                output.append(input[offset + index] ^ keystream[index])
            }
            // Increment the 128-bit big-endian counter.
            var carry = true
            var index = 15
            while carry && index >= 0 {
                let sum = Int(counter[index]) + 1
                counter[index] = UInt8(sum & 0xff)
                carry = sum > 0xff
                index -= 1
            }
            offset += chunk
        }
        return output
    }
}

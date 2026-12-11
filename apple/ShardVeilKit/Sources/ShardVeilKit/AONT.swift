import Foundation

/// All-or-Nothing Transform (AONT) over BLAKE3 XOF — byte-for-byte compatible with Rust `shardveil-core::aont`.
public enum AONT {
    public static let magic = Data("AONT".utf8)
    public static let headerLen = 8
    public static let tailLen = 32
    public static let overhead = headerLen + tailLen

    private static let streamContext = "shardveil-aont-stream-v1"
    private static let digestContext = "shardveil-aont-digest-v1"

    public static func encode(_ input: Data) throws -> Data {
        let pkgKey = try randomBytes(32)
        return try encode(input, packageKey: pkgKey)
    }

    public static func encode(_ input: Data, packageKey: Data) throws -> Data {
        guard packageKey.count == 32 else {
            throw ShardVeilError.aontFailure("package key must be 32 bytes")
        }
        var body = Data(capacity: headerLen + input.count + tailLen)
        body.append(magic)
        body.append(uint32BE(UInt32(input.count)))
        body.append(input)

        var stream = BLAKE3(deriveKeyContext: streamContext)
        stream.update(packageKey)
        let mask = stream.finalizeXOF(length: body.count)
        for i in 0..<body.count {
            body[i] ^= mask[i]
        }

        let h = BLAKE3.deriveKey(context: digestContext, material: body)
        var tail = Data(count: tailLen)
        for i in 0..<tailLen {
            tail[i] = packageKey[i] ^ h[i]
        }
        body.append(tail)
        return body
    }

    public static func decode(_ package: Data) throws -> Data {
        guard package.count >= overhead else {
            throw ShardVeilError.aontFailure("AONT package too short")
        }
        let split = package.count - tailLen
        let maskedBody = package.subdata(in: 0..<split)
        let tail = package.subdata(in: split..<package.count)

        let h = BLAKE3.deriveKey(context: digestContext, material: maskedBody)
        var pkgKey = Data(count: 32)
        for i in 0..<32 {
            pkgKey[i] = tail[i] ^ h[i]
        }

        var stream = BLAKE3(deriveKeyContext: streamContext)
        stream.update(pkgKey)
        let mask = stream.finalizeXOF(length: maskedBody.count)

        var plain = maskedBody
        for i in 0..<plain.count {
            plain[i] ^= mask[i]
        }

        guard constantTimeEqual(plain.subdata(in: 0..<4), magic) else {
            throw ShardVeilError.aontFailure("AONT integrity check failed (missing or tampered shard)")
        }
        let origLen = Int(readUInt32BE(plain, at: 4))
        guard headerLen + origLen == plain.count else {
            throw ShardVeilError.aontFailure("AONT decoded length mismatch")
        }
        return plain.subdata(in: headerLen..<plain.count)
    }
}

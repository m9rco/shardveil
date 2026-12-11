import CryptoKit
import Foundation

public enum ShardVeilError: LocalizedError, Sendable {
    case invalidSeed(String)
    case invalidPublicIdentity(String)
    case fingerprintMismatch(expected: String, actual: String)
    case lowOrderSharedSecret
    case invalidPairingUri(String)
    case cryptoFailure(String)
    case aontFailure(String)
    case codebookFailure(String)
    case shardFailure(String)
    case idexFailure(String)
    case s3Error(status: Int, message: String)

    public var errorDescription: String? {
        switch self {
        case .invalidSeed(let s): return "Invalid seed: \(s)"
        case .invalidPublicIdentity(let s): return "Invalid public identity: \(s)"
        case .fingerprintMismatch(let e, let a): return "Fingerprint mismatch: expected \(e), got \(a)"
        case .lowOrderSharedSecret: return "Rejected low-order X25519 shared secret"
        case .invalidPairingUri(let s): return "Invalid pairing URI: \(s)"
        case .cryptoFailure(let s): return "Crypto error: \(s)"
        case .aontFailure(let s): return "AONT error: \(s)"
        case .codebookFailure(let s): return "Codebook error: \(s)"
        case .shardFailure(let s): return "Shard error: \(s)"
        case .idexFailure(let s): return ".idex error: \(s)"
        case .s3Error(let code, let msg): return "S3 HTTP \(code): \(msg)"
        }
    }
}

public let publicKeyPrefix = "shardveil-v1"
private let seedExpandSalt = Data("shardveil-identity-seed-v1".utf8)
private let channelRootSalt = Data("shardveil-channel-root-v1".utf8)

/// Persistent Ed25519 + X25519 identity derived identically to Rust `shardveil-core::identity`.
public struct IdentityKeyPair: Sendable {
    public let masterSeed: Data
    public let ed25519Private: Curve25519.Signing.PrivateKey
    public let x25519Private: Curve25519.KeyAgreement.PrivateKey

    public init(masterSeed: Data) throws {
        guard masterSeed.count == 32 else {
            throw ShardVeilError.invalidSeed("master seed must be 32 bytes")
        }
        self.masterSeed = masterSeed
        let ikm = SymmetricKey(data: masterSeed)
        let edSeed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: seedExpandSalt,
            info: Data("ed25519-identity".utf8),
            outputByteCount: 32
        )
        let xSeed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: seedExpandSalt,
            info: Data("x25519-static".utf8),
            outputByteCount: 32
        )
        let edRaw = edSeed.withUnsafeBytes { Data($0) }
        let xRaw = xSeed.withUnsafeBytes { Data($0) }
        self.ed25519Private = try Curve25519.Signing.PrivateKey(rawRepresentation: edRaw)
        self.x25519Private = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: xRaw)
    }

    public static func generate() throws -> IdentityKeyPair {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw ShardVeilError.cryptoFailure("SecRandomCopyBytes failed: \(status)")
        }
        return try IdentityKeyPair(masterSeed: Data(bytes))
    }

    public static func fromMasterSeedBase64(_ b64: String) throws -> IdentityKeyPair {
        guard let raw = Data(base64Encoded: b64.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw ShardVeilError.invalidSeed("invalid base64")
        }
        return try IdentityKeyPair(masterSeed: raw)
    }

    public var masterSeedBase64: String {
        masterSeed.base64EncodedString()
    }

    public var publicIdentity: PublicIdentity {
        PublicIdentity(
            ed25519Pub: ed25519Private.publicKey.rawRepresentation,
            x25519Pub: x25519Private.publicKey.rawRepresentation
        )
    }

    public var fingerprint: String { publicIdentity.fingerprint }
    public var publicLine: String { publicIdentity.publicLine }

    public func sign(_ data: Data) throws -> Data {
        try ed25519Private.signature(for: data)
    }

    public func staticDH(peer: PublicIdentity) throws -> Data {
        let peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer.x25519Pub)
        let shared = try x25519Private.sharedSecretFromKeyAgreement(with: peerPub)
        let raw = shared.withUnsafeBytes { Data($0) }
        if raw.allSatisfy({ $0 == 0 }) {
            throw ShardVeilError.lowOrderSharedSecret
        }
        return raw
    }
}

public struct PublicIdentity: Equatable, Hashable, Codable, Sendable {
    public let ed25519Pub: Data
    public let x25519Pub: Data

    public init(ed25519Pub: Data, x25519Pub: Data) {
        self.ed25519Pub = ed25519Pub
        self.x25519Pub = x25519Pub
    }

    public var rawBytes: Data {
        var out = Data(capacity: 64)
        out.append(ed25519Pub)
        out.append(x25519Pub)
        return out
    }

    public var fingerprint: String {
        let digest = Data(SHA256.hash(data: rawBytes))
        let b64 = digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(b64)"
    }

    public var publicLine: String {
        "\(publicKeyPrefix) \(rawBytes.base64EncodedString())"
    }

    public static func fromLine(_ line: String) throws -> PublicIdentity {
        let parts = line.split(whereSeparator: { $0.isWhitespace })
        guard parts.count == 2, parts[0] == publicKeyPrefix,
              let raw = Data(base64Encoded: String(parts[1])),
              raw.count == 64
        else {
            throw ShardVeilError.invalidPublicIdentity("expected '\(publicKeyPrefix) <64B-base64>'")
        }
        let ed = raw.subdata(in: 0..<32)
        let x = raw.subdata(in: 32..<64)
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: ed)
        guard !x.allSatisfy({ $0 == 0 }) else {
            throw ShardVeilError.invalidPublicIdentity("X25519 key is all-zero")
        }
        return PublicIdentity(ed25519Pub: ed, x25519Pub: x)
    }

    public func verifyFingerprint(_ expectedPin: String) throws {
        let actual = fingerprint
        guard constantTimeEqual(Data(actual.utf8), Data(expectedPin.utf8)) else {
            throw ShardVeilError.fingerprintMismatch(expected: expectedPin, actual: actual)
        }
    }

    public func verifySignature(_ signature: Data, for message: Data) throws {
        let vk = try Curve25519.Signing.PublicKey(rawRepresentation: ed25519Pub)
        guard vk.isValidSignature(signature, for: message) else {
            throw ShardVeilError.cryptoFailure("Ed25519 signature verification failed")
        }
    }
}

/// Symmetrically derive the 32-byte channel root key shared by two peers (matches Rust byte-for-byte).
public func deriveChannelRootKey(
    local: IdentityKeyPair,
    peer: PublicIdentity,
    channelId: String,
    psk: Data? = nil
) throws -> Data {
    let dh = try local.staticDH(peer: peer)
    let localRaw = local.publicIdentity.rawBytes
    let peerRaw = peer.rawBytes
    let (first, second) = localRaw.lexicographicallyPrecedes(peerRaw)
        ? (localRaw, peerRaw)
        : (peerRaw, localRaw)

    var ikm = Data()
    ikm.append(dh)
    if let psk { ikm.append(psk) }

    var saltHash = SHA256()
    saltHash.update(data: channelRootSalt)
    saltHash.update(data: first)
    saltHash.update(data: second)
    let chanBytes = Data(channelId.utf8)
    saltHash.update(data: uint32BE(UInt32(chanBytes.count)))
    saltHash.update(data: chanBytes)
    let salt = Data(saltHash.finalize())

    let derived = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: ikm),
        salt: salt,
        info: Data("shardveil-channel-root-key".utf8),
        outputByteCount: 32
    )
    return derived.withUnsafeBytes { Data($0) }
}

/// Pairing URI (`shardveil://channel?...`) interoperable with the Rust `shardveil` CLI.
public struct ChannelPairingUri: Equatable, Sendable {
    public var endpoint: String
    public var bucket: String
    public var region: String
    public var channel: String
    public var peerIdentity: String
    public var peerPin: String
    public var pskBase64: String?

    public init(
        endpoint: String,
        bucket: String,
        region: String,
        channel: String,
        peerIdentity: String,
        peerPin: String,
        pskBase64: String? = nil
    ) {
        self.endpoint = endpoint
        self.bucket = bucket
        self.region = region
        self.channel = channel
        self.peerIdentity = peerIdentity
        self.peerPin = peerPin
        self.pskBase64 = pskBase64
    }

    public func encode() -> String {
        var qs = [
            "endpoint=\(pctEncode(endpoint))",
            "bucket=\(pctEncode(bucket))",
            "region=\(pctEncode(region))",
            "channel=\(pctEncode(channel))",
            "peer=\(pctEncode(peerIdentity))",
            "pin=\(pctEncode(peerPin))",
        ]
        if let psk = pskBase64, !psk.isEmpty {
            qs.append("psk=\(pctEncode(psk))")
        }
        return "shardveil://channel?\(qs.joined(separator: "&"))"
    }

    public static func parse(_ uri: String) throws -> ChannelPairingUri {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("shardveil://channel?") else {
            throw ShardVeilError.invalidPairingUri("must start with shardveil://channel?")
        }
        let query = String(trimmed.dropFirst("shardveil://channel?".count))
        var params: [String: String] = [:]
        for pair in query.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { continue }
            let k = String(kv[0])
            let v = String(kv[1]).removingPercentEncoding ?? String(kv[1])
            params[k] = v
        }
        guard let endpoint = params["endpoint"],
              let bucket = params["bucket"],
              let channel = params["channel"],
              let peerId = params["peer"],
              let pin = params["pin"]
        else {
            throw ShardVeilError.invalidPairingUri("missing required query fields")
        }
        let parsedPeer = try PublicIdentity.fromLine(peerId)
        try parsedPeer.verifyFingerprint(pin)
        return ChannelPairingUri(
            endpoint: endpoint,
            bucket: bucket,
            region: params["region"] ?? "us-east-1",
            channel: channel,
            peerIdentity: peerId,
            peerPin: pin,
            pskBase64: params["psk"]
        )
    }

    private func pctEncode(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }
}

// MARK: - Shared Binary Helpers

@inline(__always)
func uint16BE(_ v: UInt16) -> Data {
    var be = v.bigEndian
    return withUnsafeBytes(of: &be) { Data($0) }
}

@inline(__always)
func uint32BE(_ v: UInt32) -> Data {
    var be = v.bigEndian
    return withUnsafeBytes(of: &be) { Data($0) }
}

@inline(__always)
func uint64BE(_ v: UInt64) -> Data {
    var be = v.bigEndian
    return withUnsafeBytes(of: &be) { Data($0) }
}

func readUInt16BE(_ data: Data, at offset: Int) -> UInt16 {
    (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
}

func readUInt32BE(_ data: Data, at offset: Int) -> UInt32 {
    (UInt32(data[offset]) << 24)
        | (UInt32(data[offset + 1]) << 16)
        | (UInt32(data[offset + 2]) << 8)
        | UInt32(data[offset + 3])
}

func readUInt64BE(_ data: Data, at offset: Int) -> UInt64 {
    var v: UInt64 = 0
    for i in 0..<8 {
        v = (v << 8) | UInt64(data[offset + i])
    }
    return v
}

func randomBytes(_ count: Int) throws -> Data {
    var buf = [UInt8](repeating: 0, count: count)
    let status = SecRandomCopyBytes(kSecRandomDefault, count, &buf)
    guard status == errSecSuccess else {
        throw ShardVeilError.cryptoFailure("SecRandomCopyBytes failed: \(status)")
    }
    return Data(buf)
}

func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
    }
    return diff == 0
}

extension Data {
    public var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

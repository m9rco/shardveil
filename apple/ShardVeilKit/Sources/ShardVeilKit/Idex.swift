import CryptoKit
import Foundation

/// Five-Magic-Header Atomic Pointer (`.idex`) with smooth cross-magic migration & anti-rollback chain.
/// Byte-for-byte compatible with Rust `shardveil-core::idex` (including `[UInt8]` JSON arrays).
public let idexObjectSuffix = ".idex"
public let idexMagicLen = 5
public let idexRingWindowMax = 8
public let flagIdexPlaintext: UInt8 = 0x04

private let idx5aDisguisePrefix = Data("{\"schema\":\"metrics.idx\",\"v\":2}  ".utf8)
private let idexKeyDomain = "shardveil-idex-aead-key-v1"
private let idexAadPrefix = Data("SHARDVEIL-IDEX-AAD-v1:".utf8)

public let extTagSenderHint: UInt16 = 0x0001
public let extTagTtlHintSecs: UInt16 = 0x0002
public let extTagMigrationNote: UInt16 = 0x0003

public enum IdexMagic: String, Codable, CaseIterable, Identifiable, Sendable {
    case u5sv1
    case idex1
    case idx5a
    case sv5mp
    case u5s2c

    public var id: String { rawValue }

    public var displayName: String { rawValue.uppercased() }

    public var magicBytes: Data {
        Data(displayName.utf8)
    }

    public var formatVersion: UInt8 {
        switch self {
        case .idex1, .u5sv1: return 0x01
        case .idx5a: return 0x02
        case .sv5mp: return 0x03
        case .u5s2c: return 0x04
        }
    }

    public var supportsHistoryRing: Bool {
        self == .sv5mp || self == .u5s2c
    }

    public var supportsTlvExtensions: Bool {
        self == .u5s2c
    }

    public static func fromBytes(_ raw: Data) throws -> IdexMagic {
        guard raw.count >= idexMagicLen else {
            throw ShardVeilError.idexFailure(".idex header too short")
        }
        let prefix = raw.subdata(in: 0..<5)
        switch String(data: prefix, encoding: .ascii) {
        case "U5SV1": return .u5sv1
        case "IDEX1": return .idex1
        case "IDX5A": return .idx5a
        case "SV5MP": return .sv5mp
        case "U5S2C": return .u5s2c
        default:
            throw ShardVeilError.idexFailure("unrecognized .idex 5-byte magic header: \(prefix.hexString)")
        }
    }
}

public struct IdexExtensionTlv: Codable, Equatable, Sendable {
    public var tag: UInt16
    public var critical: Bool
    public var value: [UInt8]

    public init(tag: UInt16, critical: Bool, value: [UInt8]) {
        self.tag = tag
        self.critical = critical
        self.value = value
    }
}

public struct EpochCommit: Codable, Equatable, Sendable {
    public var epoch: UInt64
    public var committed_at_ms: UInt64
    public var envelope_id: [UInt8] // 16 bytes
    public var mix_salt: [UInt8] // 16 bytes
    public var aont_len: Int
    public var geometry: ShardGeometry
    public var codebook_id: [UInt8] // 16 bytes
    public var shard_root_hash: [UInt8] // 32 bytes
    public var encryption: EncryptionMode

    public init(
        epoch: UInt64,
        committedAtMs: UInt64,
        envelopeId: Data,
        mixSalt: Data,
        aontLen: Int,
        geometry: ShardGeometry,
        codebookId: Data,
        shardRootHash: Data,
        encryption: EncryptionMode = .u5sv1
    ) {
        self.epoch = epoch
        self.committed_at_ms = committedAtMs
        self.envelope_id = Array(envelopeId)
        self.mix_salt = Array(mixSalt)
        self.aont_len = aontLen
        self.geometry = geometry
        self.codebook_id = Array(codebookId)
        self.shard_root_hash = Array(shardRootHash)
        self.encryption = encryption
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.epoch = try c.decode(UInt64.self, forKey: .epoch)
        self.committed_at_ms = try c.decode(UInt64.self, forKey: .committed_at_ms)
        self.envelope_id = try c.decode([UInt8].self, forKey: .envelope_id)
        self.mix_salt = try c.decode([UInt8].self, forKey: .mix_salt)
        self.aont_len = try c.decode(Int.self, forKey: .aont_len)
        self.geometry = try c.decode(ShardGeometry.self, forKey: .geometry)
        self.codebook_id = try c.decode([UInt8].self, forKey: .codebook_id)
        self.shard_root_hash = try c.decode([UInt8].self, forKey: .shard_root_hash)
        self.encryption = try c.decodeIfPresent(EncryptionMode.self, forKey: .encryption) ?? .u5sv1
    }
}

public struct IdexDocument: Codable, Equatable, Sendable {
    public var magic: IdexMagic
    public var generation: UInt64
    public var prev_idex_hash: [UInt8] // 32 bytes
    public var current: EpochCommit
    public var history: [EpochCommit]
    public var extensions: [IdexExtensionTlv]

    public init(
        magic: IdexMagic,
        generation: UInt64,
        prevIdexHash: [UInt8],
        current: EpochCommit,
        history: [EpochCommit] = [],
        extensions: [IdexExtensionTlv] = []
    ) {
        self.magic = magic
        self.generation = generation
        self.prev_idex_hash = prevIdexHash
        self.current = current
        self.history = history
        self.extensions = extensions
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.magic = try c.decode(IdexMagic.self, forKey: .magic)
        self.generation = try c.decode(UInt64.self, forKey: .generation)
        self.prev_idex_hash = try c.decode([UInt8].self, forKey: .prev_idex_hash)
        self.current = try c.decode(EpochCommit.self, forKey: .current)
        self.history = try c.decodeIfPresent([EpochCommit].self, forKey: .history) ?? []
        self.extensions = try c.decodeIfPresent([IdexExtensionTlv].self, forKey: .extensions) ?? []
    }

    public static func genesis(magic: IdexMagic, commit: EpochCommit) -> IdexDocument {
        IdexDocument(
            magic: magic,
            generation: 1,
            prevIdexHash: [UInt8](repeating: 0, count: 32),
            current: commit,
            history: [],
            extensions: []
        )
    }

    public static func advance(
        prevDoc: IdexDocument,
        prevRawBytes: Data,
        nextMagic: IdexMagic,
        nextCommit: EpochCommit,
        extensions: [IdexExtensionTlv] = []
    ) throws -> IdexDocument {
        guard nextCommit.epoch > prevDoc.current.epoch else {
            throw ShardVeilError.idexFailure(
                "next epoch (\(nextCommit.epoch)) must be > previous (\(prevDoc.current.epoch))"
            )
        }
        let prevHash = Array(BLAKE3.hash(prevRawBytes))
        var history: [EpochCommit]
        if nextMagic.supportsHistoryRing {
            history = prevDoc.history
            history.append(prevDoc.current)
            if history.count > idexRingWindowMax {
                history.removeFirst(history.count - idexRingWindowMax)
            }
            history.sort { $0.epoch < $1.epoch }
        } else {
            history = []
        }

        let keptExt = nextMagic.supportsTlvExtensions ? extensions : []
        return IdexDocument(
            magic: nextMagic,
            generation: prevDoc.generation &+ 1,
            prevIdexHash: prevHash,
            current: nextCommit,
            history: history,
            extensions: keptExt
        )
    }

    public func commitsAfter(_ lastSeenEpoch: UInt64) -> [EpochCommit] {
        var out = history.filter { $0.epoch > lastSeenEpoch }
        if current.epoch > lastSeenEpoch {
            out.append(current)
        }
        out.sort { $0.epoch < $1.epoch }
        return out
    }

    public func verifyChainLink(prevRawBytes: Data) throws {
        let expected = BLAKE3.hash(prevRawBytes)
        guard constantTimeEqual(Data(prev_idex_hash), expected) else {
            throw ShardVeilError.idexFailure(".idex anti-rollback hash chain broken")
        }
    }
}

private struct LegacyIdex1Body: Codable {
    let gen: UInt64
    let prev: [UInt8]
    let cur: EpochCommit
}

private func deriveIdexKey(channelRootKey: Data, channelId: String) -> Data {
    var h = BLAKE3(deriveKeyContext: idexKeyDomain)
    h.update(channelRootKey)
    let cid = Data(channelId.utf8)
    h.update(uint32BE(UInt32(cid.count)))
    h.update(cid)
    return h.finalize()
}

public func idexObjectKey(namespace: String) -> String {
    let ns = namespace.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    return ns.isEmpty ? idexObjectSuffix : "\(ns)/\(idexObjectSuffix)"
}

public func peekIdexMagic(_ raw: Data) throws -> IdexMagic {
    try IdexMagic.fromBytes(raw)
}

public func encodeIdex(
    doc: IdexDocument,
    channelRootKey: Data,
    channelId: String,
    encryption: EncryptionMode = .u5sv1
) throws -> Data {
    try doc.current.geometry.validate()

    let magic = doc.magic
    var flags: UInt8 = (magic.supportsHistoryRing ? 1 : 0) | ((magic.supportsTlvExtensions ? 1 : 0) << 1)
    if !encryption.isEncrypted {
        flags |= flagIdexPlaintext
    }
    let nonceBytes = encryption.isEncrypted ? try randomBytes(12) : Data(count: 12)
    let disguise = (magic == .idx5a) ? idx5aDisguisePrefix : Data()

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    let plaintext: Data
    switch magic {
    case .idex1:
        let legacy = LegacyIdex1Body(gen: doc.generation, prev: doc.prev_idex_hash, cur: doc.current)
        plaintext = try encoder.encode(legacy)
    case .u5sv1, .idx5a:
        var single = doc
        single.history = []
        single.extensions = []
        plaintext = try encoder.encode(single)
    case .sv5mp:
        var ring = doc
        ring.extensions = []
        plaintext = try encoder.encode(ring)
    case .u5s2c:
        plaintext = try encoder.encode(doc)
    }

    let wireBodyLen = encryption.isEncrypted ? (plaintext.count + 16) : plaintext.count
    var header = Data(capacity: 24 + disguise.count)
    header.append(magic.magicBytes)
    header.append(magic.formatVersion)
    header.append(flags)
    header.append(UInt8(disguise.count))
    header.append(nonceBytes)
    header.append(uint32BE(UInt32(wireBodyLen)))
    header.append(disguise)

    if !encryption.isEncrypted {
        var out = Data(capacity: header.count + plaintext.count)
        out.append(header)
        out.append(plaintext)
        return out
    }

    var aad = Data(capacity: idexAadPrefix.count + channelId.utf8.count + header.count)
    aad.append(idexAadPrefix)
    aad.append(Data(channelId.utf8))
    aad.append(header)

    let keyBytes = deriveIdexKey(channelRootKey: channelRootKey, channelId: channelId)
    let sealed = try ChaChaPoly.seal(
        plaintext,
        using: SymmetricKey(data: keyBytes),
        nonce: try ChaChaPoly.Nonce(data: nonceBytes),
        authenticating: aad
    )

    var out = Data(capacity: header.count + sealed.ciphertext.count + 16)
    out.append(header)
    out.append(sealed.ciphertext)
    out.append(sealed.tag)
    return out
}

public func decodeIdex(
    raw: Data,
    channelRootKey: Data,
    channelId: String,
    allowPlaintext: Bool = false
) throws -> IdexDocument {
    guard raw.count >= 24 else {
        throw ShardVeilError.idexFailure(".idex object too short (\(raw.count) bytes)")
    }

    let magic = try IdexMagic.fromBytes(raw)
    let flags = raw[6]
    let isPlaintext = (flags & flagIdexPlaintext) != 0
    let disguiseLen = Int(raw[7])
    let nonceBytes = raw.subdata(in: 8..<20)
    let bodyLen = Int(readUInt32BE(raw, at: 20))
    let headerEnd = 24 + disguiseLen
    guard headerEnd + bodyLen == raw.count else {
        throw ShardVeilError.idexFailure(".idex length mismatch")
    }

    let header = raw.subdata(in: 0..<headerEnd)
    let body = raw.subdata(in: headerEnd..<raw.count)

    let plaintext: Data
    if isPlaintext {
        guard allowPlaintext else {
            throw ShardVeilError.idexFailure(
                "refusing unencrypted .idex pointer on an encrypted channel (enable plaintext mode only on private buckets)"
            )
        }
        plaintext = body
    } else {
        guard body.count >= 16 else {
            throw ShardVeilError.idexFailure(".idex AEAD ciphertext truncated")
        }
        var aad = Data(capacity: idexAadPrefix.count + channelId.utf8.count + header.count)
        aad.append(idexAadPrefix)
        aad.append(Data(channelId.utf8))
        aad.append(header)

        let keyBytes = deriveIdexKey(channelRootKey: channelRootKey, channelId: channelId)
        let ct = body.subdata(in: 0..<(body.count - 16))
        let tag = body.subdata(in: (body.count - 16)..<body.count)
        let box = try ChaChaPoly.SealedBox(
            nonce: try ChaChaPoly.Nonce(data: nonceBytes),
            ciphertext: ct,
            tag: tag
        )
        do {
            plaintext = try ChaChaPoly.open(box, using: SymmetricKey(data: keyBytes), authenticating: aad)
        } catch {
            throw ShardVeilError.idexFailure(".idex AEAD authentication failed")
        }
    }

    let decoder = JSONDecoder()
    var doc: IdexDocument
    if magic == .idex1 {
        let legacy = try decoder.decode(LegacyIdex1Body.self, from: plaintext)
        doc = IdexDocument(
            magic: .idex1,
            generation: legacy.gen,
            prevIdexHash: legacy.prev,
            current: legacy.cur,
            history: [],
            extensions: []
        )
    } else {
        doc = try decoder.decode(IdexDocument.self, from: plaintext)
        doc.magic = magic
    }

    for ext in doc.extensions {
        let isKnown = ext.tag == extTagSenderHint
            || ext.tag == extTagTtlHintSecs
            || ext.tag == extTagMigrationNote
        if ext.critical && !isKnown {
            throw ShardVeilError.idexFailure(
                String(format: "unsupported critical .idex extension TLV 0x%04x", ext.tag)
            )
        }
    }

    try doc.current.geometry.validate()
    return doc
}

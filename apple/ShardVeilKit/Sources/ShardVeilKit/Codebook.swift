import Foundation

/// Hybrid Assembly Codebook (`shardveil-builtin-v1` + custom JSON codebooks).
/// Byte-for-byte compatible with Rust `shardveil-core::codebook` (identical `id`, S3 keys, and S-box mixing).
public struct ExtensionEntry: Codable, Equatable, Sendable {
    public let ext: String
    public let content_type: String

    public init(ext: String, contentType: String) {
        self.ext = ext
        self.content_type = contentType
    }
}

public struct CodebookSpec: Codable, Equatable, Sendable {
    public let name: String
    public let version: UInt32
    public let prefixes: [String]
    public let stems: [String]
    public let extensions: [ExtensionEntry]
    public let container_tags: [[UInt8]]
    public let sbox_pages: [[UInt8]]

    /// Exact byte-for-byte JSON emitted by Rust `serde_json::to_vec(&spec)` (struct declaration key order, no escaped slashes).
    func canonicalRustJSON() throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.withoutEscapingSlashes]
        func s<T: Encodable>(_ v: T) throws -> String {
            String(decoding: try enc.encode(v), as: UTF8.self)
        }
        let extsJSON = try extensions.map { entry in
            "{\"ext\":\(try s(entry.ext)),\"content_type\":\(try s(entry.content_type))}"
        }.joined(separator: ",")
        let json = "{"
            + "\"name\":\(try s(name)),"
            + "\"version\":\(version),"
            + "\"prefixes\":\(try s(prefixes)),"
            + "\"stems\":\(try s(stems)),"
            + "\"extensions\":[\(extsJSON)],"
            + "\"container_tags\":\(try s(container_tags)),"
            + "\"sbox_pages\":\(try s(sbox_pages))"
            + "}"
        return Data(json.utf8)
    }
}

public struct Codebook: Sendable {
    public static let headerLen = 24
    public static let trailerLen = 8
    public static let wrapperOverhead = headerLen + trailerLen
    public static let numSboxPages = 16

    private static let builtinSboxDomain = "shardveil-builtin-codebook-sbox-v1"
    private static let mixMaskDomain = "shardveil-codebook-mix-mask-v1"
    private static let wrapperTagDomain = "shardveil-codebook-wrapper-tag-v1"
    private static let objectKeyDomain = "shardveil-codebook-s3-key-v1"

    public let spec: CodebookSpec
    private let forwardPages: [[UInt8]]
    private let inversePages: [[UInt8]]
    public let id: Data // 16 bytes

    public var name: String { spec.name }
    public var idHex: String { id.hexString }

    public static let builtin: Codebook = {
        var pages: [[UInt8]] = []
        pages.reserveCapacity(numSboxPages)
        for idx in 0..<numSboxPages {
            pages.append(generateBijectivePage(domain: builtinSboxDomain, pageIndex: UInt32(idx)))
        }
        let spec = CodebookSpec(
            name: "shardveil-builtin-v1",
            version: 1,
            prefixes: [
                "assets/chunks",
                "telemetry/v2/batches",
                "cdn/tiles",
                "media/segments",
                "cache/blobs",
                "analytics/parts",
                "static/bundles",
                "runtime/packs",
            ],
            stems: [
                "chunk", "part", "tile", "seg", "blob", "frame",
                "pack", "block", "batch", "slice", "asset", "unit",
            ],
            extensions: [
                ExtensionEntry(ext: ".dat", contentType: "application/octet-stream"),
                ExtensionEntry(ext: ".bin", contentType: "application/octet-stream"),
                ExtensionEntry(ext: ".pack", contentType: "application/octet-stream"),
                ExtensionEntry(ext: ".seg", contentType: "application/octet-stream"),
                ExtensionEntry(ext: ".wasm", contentType: "application/wasm"),
                ExtensionEntry(ext: ".webp", contentType: "image/webp"),
                ExtensionEntry(ext: ".gz", contentType: "application/gzip"),
                ExtensionEntry(ext: ".parquet", contentType: "application/vnd.apache.parquet"),
            ],
            container_tags: [
                [0x53, 0x56, 0x50, 0x4B, 0x00, 0x01, 0x00, 0x00],
                [0x54, 0x4C, 0x4D, 0x32, 0x00, 0x02, 0x01, 0x00],
                [0x43, 0x44, 0x4E, 0x54, 0x01, 0x00, 0x00, 0x04],
                [0x4D, 0x53, 0x45, 0x47, 0x00, 0x00, 0x01, 0x08],
                [0x42, 0x50, 0x41, 0x4B, 0x02, 0x00, 0x00, 0x00],
                [0x41, 0x50, 0x52, 0x54, 0x00, 0x01, 0x02, 0x00],
                [0x43, 0x42, 0x4C, 0x42, 0x01, 0x01, 0x00, 0x00],
                [0x52, 0x50, 0x4B, 0x31, 0x00, 0x04, 0x00, 0x00],
            ],
            sbox_pages: pages
        )
        return try! Codebook(spec: spec)
    }()

    public init(spec: CodebookSpec) throws {
        guard !spec.name.isEmpty,
              !spec.prefixes.isEmpty,
              !spec.stems.isEmpty,
              !spec.extensions.isEmpty,
              !spec.container_tags.isEmpty,
              spec.sbox_pages.count >= 4
        else {
            throw ShardVeilError.codebookFailure("invalid codebook spec fields")
        }

        var fwd: [[UInt8]] = []
        var inv: [[UInt8]] = []
        for (idx, page) in spec.sbox_pages.enumerated() {
            guard page.count == 256 else {
                throw ShardVeilError.codebookFailure("S-box page \(idx) must have 256 bytes")
            }
            var invPage = [UInt8](repeating: 0, count: 256)
            var seen = [Bool](repeating: false, count: 256)
            for (i, b) in page.enumerated() {
                if seen[Int(b)] {
                    throw ShardVeilError.codebookFailure("S-box page \(idx) is not bijective")
                }
                seen[Int(b)] = true
                invPage[Int(b)] = UInt8(i)
            }
            fwd.append(page)
            inv.append(invPage)
        }

        // Compute canonical JSON identical to Rust `serde_json::to_vec(&spec)` (exact struct field order)
        let canonical = try spec.canonicalRustJSON()
        let digest = BLAKE3.deriveKey(context: "shardveil-codebook-id-v1", material: canonical)

        self.spec = spec
        self.forwardPages = fwd
        self.inversePages = inv
        self.id = digest.subdata(in: 0..<16)
    }

    public static func fromJSON(_ json: String) throws -> Codebook {
        let spec = try JSONDecoder().decode(CodebookSpec.self, from: Data(json.utf8))
        return try Codebook(spec: spec)
    }

    public func deriveObjectKey(
        scheduleKey: Data,
        namespace: String,
        epoch: UInt64,
        slotIndex: UInt16
    ) -> (key: String, contentType: String) {
        var h = BLAKE3(deriveKeyContext: Self.objectKeyDomain)
        h.update(scheduleKey)
        h.update(id)
        h.update(Data(namespace.utf8))
        h.update(uint64BE(epoch))
        h.update(uint16BE(slotIndex))
        let digest = h.finalize()

        let prefixIdx = Int(readUInt16BE(digest, at: 0)) % spec.prefixes.count
        let stemIdx = Int(readUInt16BE(digest, at: 2)) % spec.stems.count
        let extIdx = Int(readUInt16BE(digest, at: 4)) % spec.extensions.count

        let bucketDir = digest.subdata(in: 6..<8).hexString
        let token = digest.subdata(in: 8..<18).hexString
        let prefix = spec.prefixes[prefixIdx]
        let stem = spec.stems[stemIdx]
        let ext = spec.extensions[extIdx]

        let ns = namespace.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let key = ns.isEmpty
            ? "\(prefix)/\(bucketDir)/\(stem)-\(token)\(ext.ext)"
            : "\(ns)/\(prefix)/\(bucketDir)/\(stem)-\(token)\(ext.ext)"
        return (key, ext.content_type)
    }

    public func wrapShard(
        scheduleKey: Data,
        epoch: UInt64,
        slotIndex: UInt16,
        stripeSize: Int,
        raw: Data
    ) -> Data {
        let stripeWidth = max(stripeSize, 16)
        var maskH = BLAKE3(deriveKeyContext: Self.mixMaskDomain)
        maskH.update(scheduleKey)
        maskH.update(id)
        maskH.update(uint64BE(epoch))
        maskH.update(uint16BE(slotIndex))
        let fullXof = maskH.finalizeXOF(length: 20 + raw.count)
        let hdrXof = fullXof.subdata(in: 0..<20)

        let tagIdx = Int(readUInt16BE(hdrXof, at: 0)) % spec.container_tags.count
        var header = Data(count: Self.headerLen)
        for i in 0..<8 { header[i] = spec.container_tags[tagIdx][i] }
        let lenBytes = uint32BE(UInt32(raw.count))
        for i in 0..<4 { header[8 + i] = lenBytes[i] ^ hdrXof[2 + i] }
        for i in 0..<12 { header[12 + i] = hdrXof[6 + i] }

        let pageSeed = Int(readUInt16BE(hdrXof, at: 18))
        let numPages = forwardPages.count
        var mixed = Data(count: raw.count)
        let rawBytes = Array(raw)
        let xofBytes = Array(fullXof)

        var offset = 0
        var stripeIdx = 0
        while offset < rawBytes.count {
            let take = min(stripeWidth, rawBytes.count - offset)
            let page = forwardPages[(pageSeed + stripeIdx) % numPages]
            for j in 0..<take {
                let x = rawBytes[offset + j] ^ xofBytes[20 + offset + j]
                mixed[offset + j] = page[Int(x)]
            }
            offset += take
            stripeIdx += 1
        }

        let trailer = computeTrailer(
            scheduleKey: scheduleKey,
            epoch: epoch,
            slotIndex: slotIndex,
            header: header,
            mixed: mixed
        )

        var out = Data(capacity: Self.wrapperOverhead + mixed.count)
        out.append(header)
        out.append(mixed)
        out.append(trailer)
        return out
    }

    public func unwrapShard(
        scheduleKey: Data,
        epoch: UInt64,
        slotIndex: UInt16,
        stripeSize: Int,
        wrapped: Data
    ) throws -> Data {
        guard wrapped.count >= Self.wrapperOverhead else {
            throw ShardVeilError.codebookFailure("wrapped shard truncated")
        }
        let header = wrapped.subdata(in: 0..<Self.headerLen)
        let trailerStart = wrapped.count - Self.trailerLen
        let mixed = wrapped.subdata(in: Self.headerLen..<trailerStart)
        let trailer = wrapped.subdata(in: trailerStart..<wrapped.count)

        let expectedTrailer = computeTrailer(
            scheduleKey: scheduleKey,
            epoch: epoch,
            slotIndex: slotIndex,
            header: header,
            mixed: mixed
        )
        guard constantTimeEqual(trailer, expectedTrailer) else {
            throw ShardVeilError.codebookFailure("codebook shard integrity tag mismatch at slot \(slotIndex)")
        }

        let stripeWidth = max(stripeSize, 16)
        var maskH = BLAKE3(deriveKeyContext: Self.mixMaskDomain)
        maskH.update(scheduleKey)
        maskH.update(id)
        maskH.update(uint64BE(epoch))
        maskH.update(uint16BE(slotIndex))
        let fullXof = maskH.finalizeXOF(length: 20 + mixed.count)
        let hdrXof = fullXof.subdata(in: 0..<20)

        let tagIdx = Int(readUInt16BE(hdrXof, at: 0)) % spec.container_tags.count
        let expectedTag = Data(spec.container_tags[tagIdx])
        guard constantTimeEqual(header.subdata(in: 0..<8), expectedTag) else {
            throw ShardVeilError.codebookFailure("codebook container header mismatch at slot \(slotIndex)")
        }

        var lenBytes = Data(count: 4)
        for i in 0..<4 { lenBytes[i] = header[8 + i] ^ hdrXof[2 + i] }
        let declaredLen = Int(readUInt32BE(lenBytes, at: 0))
        guard declaredLen == mixed.count else {
            throw ShardVeilError.codebookFailure("declared shard length mismatch")
        }

        let pageSeed = Int(readUInt16BE(hdrXof, at: 18))
        let numPages = inversePages.count
        var raw = Data(count: mixed.count)
        let mixedBytes = Array(mixed)
        let xofBytes = Array(fullXof)

        var offset = 0
        var stripeIdx = 0
        while offset < mixedBytes.count {
            let take = min(stripeWidth, mixedBytes.count - offset)
            let invPage = inversePages[(pageSeed + stripeIdx) % numPages]
            for j in 0..<take {
                raw[offset + j] = invPage[Int(mixedBytes[offset + j])] ^ xofBytes[20 + offset + j]
            }
            offset += take
            stripeIdx += 1
        }
        return raw
    }

    private func computeTrailer(
        scheduleKey: Data,
        epoch: UInt64,
        slotIndex: UInt16,
        header: Data,
        mixed: Data
    ) -> Data {
        var h = BLAKE3(deriveKeyContext: Self.wrapperTagDomain)
        h.update(scheduleKey)
        h.update(id)
        h.update(uint64BE(epoch))
        h.update(uint16BE(slotIndex))
        h.update(header)
        h.update(mixed)
        return h.finalize().subdata(in: 0..<Self.trailerLen)
    }

    private static func generateBijectivePage(domain: String, pageIndex: UInt32) -> [UInt8] {
        var table = (0..<256).map { UInt8($0) }
        var h = BLAKE3(deriveKeyContext: domain)
        h.update(uint32BE(pageIndex))
        let rng = Array(h.finalizeXOF(length: 512))
        for i in stride(from: 255, through: 1, by: -1) {
            let randU16 = (Int(rng[i * 2]) << 8) | Int(rng[i * 2 + 1])
            let j = randU16 % (i + 1)
            table.swapAt(i, j)
        }
        return table
    }
}

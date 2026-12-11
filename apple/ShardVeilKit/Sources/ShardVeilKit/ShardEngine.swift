import Foundation

// MARK: - Shard Geometry & Roles

public enum EncryptionMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case u5sv1
    case none

    public var id: String { rawValue }
    public var isEncrypted: Bool { self == .u5sv1 }

    public var title: String {
        switch self {
        case .u5sv1: return "U5SV1 端到端加密（默认安全）"
        case .none: return "不加密 / 明文（仅私有桶）"
        }
    }
}

public struct ShardGeometry: Codable, Equatable, Sendable {
    public var real_shards: UInt16
    public var rs_parity_shards: UInt16
    public var decoy_shards: UInt16
    public var stripe_size: Int
    public var min_shard_quantum: Int

    public static let direct = ShardGeometry(
        realShards: 1,
        rsParityShards: 0,
        decoyShards: 0,
        stripeSize: 16,
        minShardQuantum: 0
    )

    public static let lite = ShardGeometry(
        realShards: 2,
        rsParityShards: 0,
        decoyShards: 1,
        stripeSize: 64,
        minShardQuantum: 256
    )

    public static let covert8x4 = ShardGeometry(
        realShards: 8,
        rsParityShards: 0,
        decoyShards: 4,
        stripeSize: 64,
        minShardQuantum: 4096
    )

    public static let resilient8x4x4 = ShardGeometry(
        realShards: 8,
        rsParityShards: 4,
        decoyShards: 4,
        stripeSize: 64,
        minShardQuantum: 4096
    )

    public static let `default` = ShardGeometry.direct

    public init(
        realShards: UInt16 = 1,
        rsParityShards: UInt16 = 0,
        decoyShards: UInt16 = 0,
        stripeSize: Int = 16,
        minShardQuantum: Int = 0
    ) {
        self.real_shards = realShards
        self.rs_parity_shards = rsParityShards
        self.decoy_shards = decoyShards
        self.stripe_size = stripeSize
        self.min_shard_quantum = minShardQuantum
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.real_shards = try c.decode(UInt16.self, forKey: .real_shards)
        self.rs_parity_shards = try c.decodeIfPresent(UInt16.self, forKey: .rs_parity_shards) ?? 0
        self.decoy_shards = try c.decode(UInt16.self, forKey: .decoy_shards)
        self.stripe_size = try c.decode(Int.self, forKey: .stripe_size)
        self.min_shard_quantum = try c.decode(Int.self, forKey: .min_shard_quantum)
    }

    public var isSingleObject: Bool { real_shards == 1 && rs_parity_shards == 0 && decoy_shards == 0 }
    public var codedShards: UInt16 { real_shards + rs_parity_shards }
    public var shardCount: UInt16 { real_shards + rs_parity_shards + decoy_shards }
    public var totalObjectsN: UInt16 { shardCount + 1 }

    public func validate() throws {
        guard real_shards >= 1 else {
            throw ShardVeilError.shardFailure("real_shards must be >= 1")
        }
        guard codedShards <= 255 else {
            throw ShardVeilError.shardFailure("coded_shards must be <= 255")
        }
        guard shardCount <= 256 else {
            throw ShardVeilError.shardFailure("total shards must be <= 256")
        }
        guard stripe_size >= 16 && stripe_size % 16 == 0 else {
            throw ShardVeilError.shardFailure("stripe_size must be a multiple of 16 (>= 16)")
        }
    }
}

public enum ShardRole: Equatable, Sendable {
    case data(Int)
    case parity(Int)
    case decoy(Int)

    public var isDecoy: Bool {
        if case .decoy = self { return true }
        return false
    }

    public var isCoded: Bool { !isDecoy }
}

public struct PreparedShard: Sendable {
    public let slotIndex: UInt16
    public let s3Key: String
    public let contentType: String
    public let bytes: Data
    public let blake3Hash: Data
    public let role: ShardRole
    public var isDecoy: Bool { role.isDecoy }
}

public struct ShardBatch: Sendable {
    public let shards: [PreparedShard]
    public let shardRootHash: Data // 32 bytes
    public let perShardWrappedLen: Int
}

public struct PlannedSlot: Sendable {
    public let slotIndex: UInt16
    public let s3Key: String
    public let contentType: String
    public let role: ShardRole
    public var isDecoy: Bool { role.isDecoy }
}

public struct RecoveryStats: Equatable, Sendable {
    public var validCodedShards: Int = 0
    public var rsReconstructedDataShards: Int = 0
    public var missingOrCorruptCoded: Int = 0
    public var decoysVerified: Int = 0
}

// MARK: - Operation Modes, Pacing, Dynamic Rate & Cloud Provider Presets

public enum PacingProfile: String, Codable, CaseIterable, Sendable {
    case stealth
    case balanced
    case performance

    public var config: PacingConfig {
        switch self {
        case .stealth:
            return PacingConfig(
                maxConcurrency: 2,
                shardJitterMinMs: 80,
                shardJitterMaxMs: 260,
                commitSettleMinMs: 120,
                commitSettleMaxMs: 350,
                pollMinMs: 800,
                pollMaxMs: 4000,
                fetchDecoys: true,
                shuffleOrder: true,
                retryMaxAttempts: 5,
                retryBaseMs: 150
            )
        case .balanced:
            return PacingConfig(
                maxConcurrency: 4,
                shardJitterMinMs: 15,
                shardJitterMaxMs: 65,
                commitSettleMinMs: 25,
                commitSettleMaxMs: 80,
                pollMinMs: 250,
                pollMaxMs: 1500,
                fetchDecoys: true,
                shuffleOrder: true,
                retryMaxAttempts: 4,
                retryBaseMs: 100
            )
        case .performance:
            return PacingConfig(
                maxConcurrency: 6,
                shardJitterMinMs: 0,
                shardJitterMaxMs: 10,
                commitSettleMinMs: 0,
                commitSettleMaxMs: 8,
                pollMinMs: 40,
                pollMaxMs: 350,
                fetchDecoys: false,
                shuffleOrder: true,
                retryMaxAttempts: 3,
                retryBaseMs: 50
            )
        }
    }
}

public struct PacingConfig: Codable, Equatable, Sendable {
    public var maxConcurrency: Int
    public var shardJitterMinMs: UInt64
    public var shardJitterMaxMs: UInt64
    public var commitSettleMinMs: UInt64
    public var commitSettleMaxMs: UInt64
    public var pollMinMs: UInt64
    public var pollMaxMs: UInt64
    public var fetchDecoys: Bool
    public var shuffleOrder: Bool
    public var retryMaxAttempts: Int
    public var retryBaseMs: UInt64

    public static let `default` = PacingProfile.balanced.config

    public static let instant = PacingConfig(
        maxConcurrency: 6,
        shardJitterMinMs: 0,
        shardJitterMaxMs: 0,
        commitSettleMinMs: 0,
        commitSettleMaxMs: 0,
        pollMinMs: 10,
        pollMaxMs: 50,
        fetchDecoys: true,
        shuffleOrder: true,
        retryMaxAttempts: 3,
        retryBaseMs: 20
    )

    public func sampleShardJitterNs() -> UInt64 {
        sampleRangeMs(shardJitterMinMs, shardJitterMaxMs) * 1_000_000
    }

    public func sampleCommitSettleNs() -> UInt64 {
        sampleRangeMs(commitSettleMinMs, commitSettleMaxMs) * 1_000_000
    }

    public func sampleRetryBackoffNs(attempt: Int) -> UInt64 {
        let shift = UInt64(min(attempt, 5))
        let upper = max(retryBaseMs &* (1 << shift), 10)
        return sampleRangeMs(upper / 2, upper) * 1_000_000
    }

    private func sampleRangeMs(_ lo: UInt64, _ hi: UInt64) -> UInt64 {
        let top = max(lo, hi)
        if top == 0 { return 0 }
        if top == lo { return lo }
        return UInt64.random(in: lo...top)
    }
}

public struct DynamicRateConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var initialRps: Double
    public var minRps: Double
    public var maxRps: Double
    public var aimdAddRps: Double
    public var aimdDecreaseFactor: Double
    public var rttHighWatermarkMs: UInt64
    public var maxBytesPerMinute: UInt64?

    public static let `default` = DynamicRateConfig(
        enabled: true,
        initialRps: 16.0,
        minRps: 2.0,
        maxRps: 32.0,
        aimdAddRps: 1.0,
        aimdDecreaseFactor: 0.5,
        rttHighWatermarkMs: 800,
        maxBytesPerMinute: 32 * 1024 * 1024
    )

    public static let unlimited = DynamicRateConfig(
        enabled: false,
        initialRps: 64.0,
        minRps: 1.0,
        maxRps: 128.0,
        aimdAddRps: 2.0,
        aimdDecreaseFactor: 0.5,
        rttHighWatermarkMs: 1000,
        maxBytesPerMinute: nil
    )
}

public enum OperationMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case direct
    case lite
    case turbo
    case balanced
    case resilient
    case ghost

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .direct: return "Direct (默认 · 无分片)"
        case .lite: return "Lite (少量分片 2+1)"
        case .turbo: return "Turbo (高速 8+4)"
        case .balanced: return "Balanced (经典隐蔽 8+4)"
        case .resilient: return "Resilient (多云容灾 8+4+4)"
        case .ghost: return "Ghost (极隐蔽 8+4)"
        }
    }

    public var summary: String {
        switch self {
        case .direct: return "1 对象无分片 · 最低延迟与请求费 · 桶内 <=2/10 对象 · 私有桶可选不加密"
        case .lite: return "2真1诱饵少量分片 · 轻量 AONT 防半截获 · 请求数仅为 8+4 的 1/4"
        case .turbo: return "8真4诱饵 · 256 B 最小填充 · 跳过诱饵读省 33% 流量 · 128 MiB/min"
        case .balanced: return "8真4诱饵 · 4 KiB 填充 · 全诱饵掩护读 · 32 MiB/min 上限"
        case .resilient: return "8真+4 RS冗余+4诱饵 · 跨多云容忍单云完全宕机 · 64 MiB/min"
        case .ghost: return "8真4诱饵 · 16 KiB 填充 · 极低并发 + 高抖动 · 8 MiB/min 上限"
        }
    }

    public var bundle: ModeBundle {
        switch self {
        case .direct:
            return ModeBundle(
                mode: .direct,
                geometry: .direct,
                pacing: PacingProfile.performance.config,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 48.0, minRps: 4.0, maxRps: 96.0,
                    aimdAddRps: 2.0, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 600,
                    maxBytesPerMinute: 128 * 1024 * 1024
                )
            )
        case .lite:
            return ModeBundle(
                mode: .lite,
                geometry: .lite,
                pacing: PacingProfile.performance.config,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 48.0, minRps: 4.0, maxRps: 96.0,
                    aimdAddRps: 2.0, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 600,
                    maxBytesPerMinute: 128 * 1024 * 1024
                )
            )
        case .ghost:
            return ModeBundle(
                mode: .ghost,
                geometry: ShardGeometry(realShards: 8, rsParityShards: 0, decoyShards: 4, stripeSize: 64, minShardQuantum: 16 * 1024),
                pacing: PacingProfile.stealth.config,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 4.0, minRps: 1.0, maxRps: 8.0,
                    aimdAddRps: 0.25, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 900,
                    maxBytesPerMinute: 8 * 1024 * 1024
                )
            )
        case .balanced:
            return ModeBundle(
                mode: .balanced,
                geometry: ShardGeometry(realShards: 8, rsParityShards: 0, decoyShards: 4, stripeSize: 64, minShardQuantum: 4 * 1024),
                pacing: PacingProfile.balanced.config,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 16.0, minRps: 2.0, maxRps: 32.0,
                    aimdAddRps: 1.0, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 800,
                    maxBytesPerMinute: 32 * 1024 * 1024
                )
            )
        case .resilient:
            var p = PacingProfile.balanced.config
            p.shardJitterMinMs = 10
            p.shardJitterMaxMs = 50
            p.commitSettleMinMs = 20
            p.commitSettleMaxMs = 60
            return ModeBundle(
                mode: .resilient,
                geometry: ShardGeometry(realShards: 8, rsParityShards: 4, decoyShards: 4, stripeSize: 64, minShardQuantum: 4 * 1024),
                pacing: p,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 20.0, minRps: 2.0, maxRps: 40.0,
                    aimdAddRps: 1.0, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 800,
                    maxBytesPerMinute: 64 * 1024 * 1024
                )
            )
        case .turbo:
            return ModeBundle(
                mode: .turbo,
                geometry: ShardGeometry(realShards: 8, rsParityShards: 0, decoyShards: 4, stripeSize: 64, minShardQuantum: 256),
                pacing: PacingProfile.performance.config,
                rate: DynamicRateConfig(
                    enabled: true, initialRps: 48.0, minRps: 4.0, maxRps: 96.0,
                    aimdAddRps: 2.0, aimdDecreaseFactor: 0.5, rttHighWatermarkMs: 600,
                    maxBytesPerMinute: 128 * 1024 * 1024
                )
            )
        }
    }
}

public struct ModeBundle: Sendable {
    public let mode: OperationMode
    public let geometry: ShardGeometry
    public let pacing: PacingConfig
    public let rate: DynamicRateConfig
}

/// Public cloud S3 provider presets (default P2P relay architecture; custom/self-hosted is optional).
public enum CloudProvider: String, Codable, CaseIterable, Identifiable, Sendable {
    case r2
    case aws
    case oss
    case cos
    case b2
    case custom

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .r2: return "Cloudflare R2 (推荐 · 零出口费)"
        case .aws: return "AWS S3"
        case .oss: return "阿里云 OSS"
        case .cos: return "腾讯云 COS"
        case .b2: return "Backblaze B2"
        case .custom: return "自定义 / 自建 S3 (可选)"
        }
    }

    public var defaultRegion: String {
        switch self {
        case .r2: return "auto"
        case .aws: return "us-east-1"
        case .oss: return "cn-hongkong"
        case .cos: return "ap-singapore"
        case .b2: return "us-west-004"
        case .custom: return "us-east-1"
        }
    }

    public var defaultForcePathStyle: Bool {
        switch self {
        case .aws, .oss, .cos: return false
        case .r2, .b2, .custom: return true
        }
    }

    public func defaultEndpoint(region: String) -> String? {
        switch self {
        case .aws: return "https://s3.\(region).amazonaws.com"
        case .oss: return "https://oss-\(region).aliyuncs.com"
        case .cos: return "https://cos.\(region).myqcloud.com"
        case .b2: return "https://s3.\(region).backblazeb2.com"
        case .r2, .custom: return nil
        }
    }

    public var endpointPlaceholder: String {
        switch self {
        case .r2: return "https://<account-id>.r2.cloudflarestorage.com"
        case .aws: return "https://s3.us-east-1.amazonaws.com"
        case .oss: return "https://oss-cn-hongkong.aliyuncs.com"
        case .cos: return "https://cos.ap-singapore.myqcloud.com"
        case .b2: return "https://s3.us-west-004.backblazeb2.com"
        case .custom: return "https://minio.example.com"
        }
    }
}

public enum RoutingPolicy: String, Codable, CaseIterable, Identifiable, Sendable {
    case keyedSpread = "keyed-spread"
    case roundRobin = "round-robin"
    case weighted = "weighted"

    public var id: String { rawValue }
}

// MARK: - Shard Synthesis, Interleaving, Optional RS & Recovery

private let scheduleKeyDomain = "shardveil-epoch-schedule-v1"
private let stripePermDomain = "shardveil-stripe-perm-v1"
private let slotPermDomain = "shardveil-slot-perm-v1"
private let decoyBodyDomain = "shardveil-decoy-body-v1"
private let shardRootDomain = "shardveil-shard-root-v1"

public func deriveEpochScheduleKey(
    channelRootKey: Data,
    channelId: String,
    epoch: UInt64,
    envelopeId: Data,
    mixSalt: Data
) -> Data {
    var h = BLAKE3(deriveKeyContext: scheduleKeyDomain)
    h.update(channelRootKey)
    let cid = Data(channelId.utf8)
    h.update(uint32BE(UInt32(cid.count)))
    h.update(cid)
    h.update(uint64BE(epoch))
    h.update(envelopeId)
    h.update(mixSalt)
    return h.finalize()
}

private func classifyLogical(_ logicalIdx: Int, realN: Int, parityN: Int) -> ShardRole {
    if logicalIdx < realN {
        return .data(logicalIdx)
    } else if logicalIdx < realN + parityN {
        return .parity(logicalIdx - realN)
    } else {
        return .decoy(logicalIdx - realN - parityN)
    }
}

func keyedPermutation(
    domain: String,
    scheduleKey: Data,
    epoch: UInt64,
    round: UInt64,
    count n: Int
) -> [Int] {
    var perm = Array(0..<n)
    if n <= 1 { return perm }
    var h = BLAKE3(deriveKeyContext: domain)
    h.update(scheduleKey)
    h.update(uint64BE(epoch))
    h.update(uint64BE(round))
    let buf = h.finalizeXOF(length: n * 4)

    for i in stride(from: n - 1, through: 1, by: -1) {
        let off = i * 4
        let r = Int(readUInt32BE(buf, at: off))
        let j = r % (i + 1)
        perm.swapAt(i, j)
    }
    return perm
}

private func generateDecoyBody(scheduleKey: Data, epoch: UInt64, decoyIdx: UInt16, length: Int) -> Data {
    var h = BLAKE3(deriveKeyContext: decoyBodyDomain)
    h.update(scheduleKey)
    h.update(uint64BE(epoch))
    h.update(uint16BE(decoyIdx))
    return h.finalizeXOF(length: length)
}

private func computeShardRootHash(_ shards: [PreparedShard]) -> Data {
    var h = BLAKE3(deriveKeyContext: shardRootDomain)
    for shard in shards {
        h.update(uint16BE(shard.slotIndex))
        h.update(shard.blake3Hash)
    }
    return h.finalize()
}

public func buildShardBatch(
    aontPackage: Data,
    geometry: ShardGeometry,
    codebook: Codebook,
    scheduleKey: Data,
    namespace: String,
    epoch: UInt64,
    encryption: EncryptionMode = .u5sv1
) throws -> ShardBatch {
    try geometry.validate()

    // Fast path: unencrypted single-object (`1+0+0`) -> exact bytes, zero padding, zero S-box wrap
    if !encryption.isEncrypted && geometry.isSingleObject {
        let (s3Key, contentType) = codebook.deriveObjectKey(
            scheduleKey: scheduleKey,
            namespace: namespace,
            epoch: epoch,
            slotIndex: 0
        )
        let hash = BLAKE3.hash(aontPackage)
        let shard = PreparedShard(
            slotIndex: 0,
            s3Key: s3Key,
            contentType: contentType,
            bytes: aontPackage,
            blake3Hash: hash,
            role: .data(0)
        )
        let rootHash = computeShardRootHash([shard])
        return ShardBatch(shards: [shard], shardRootHash: rootHash, perShardWrappedLen: aontPackage.count)
    }

    let realN = Int(geometry.real_shards)
    let parityN = Int(geometry.rs_parity_shards)
    let decoyN = Int(geometry.decoy_shards)
    let totalN = Int(geometry.shardCount)
    let stripeSize = geometry.stripe_size

    let minNeeded = (aontPackage.count + realN - 1) / realN
    let target = max(minNeeded, geometry.min_shard_quantum, stripeSize)
    let perShardLen = ((target + stripeSize - 1) / stripeSize) * stripeSize
    let rounds = perShardLen / stripeSize
    let totalRealBytes = perShardLen * realN

    var padded = Data(capacity: totalRealBytes)
    padded.append(aontPackage)
    if padded.count < totalRealBytes {
        if encryption.isEncrypted {
            padded.append(try randomBytes(totalRealBytes - padded.count))
        } else {
            padded.append(Data(count: totalRealBytes - padded.count))
        }
    }
    let paddedBytes = Array(padded)

    // 1. Keyed per-round stripe interleaving across real data shards
    var realBodies = [[UInt8]](repeating: [UInt8](repeating: 0, count: perShardLen), count: realN)
    for round in 0..<rounds {
        let perm = keyedPermutation(
            domain: stripePermDomain,
            scheduleKey: scheduleKey,
            epoch: epoch,
            round: UInt64(round),
            count: realN
        )
        let roundOffset = round * realN * stripeSize
        let shardOffset = round * stripeSize
        for (k, targetReal) in perm.enumerated() {
            let srcStart = roundOffset + k * stripeSize
            for b in 0..<stripeSize {
                realBodies[targetReal][shardOffset + b] = paddedBytes[srcStart + b]
            }
        }
    }
    let realData = realBodies.map { Data($0) }

    // 2. Optional systematic GF(2^8) Reed-Solomon parity shards
    let parityData: [Data]
    if parityN > 0 {
        let rs = try ReedSolomonGF256(dataShards: realN, parityShards: parityN)
        parityData = try rs.encodeParity(data: realData)
    } else {
        parityData = []
    }

    // 3. Deterministic keyed decoy bodies of identical size
    var decoyData: [Data] = []
    decoyData.reserveCapacity(decoyN)
    for d in 0..<decoyN {
        decoyData.append(generateDecoyBody(scheduleKey: scheduleKey, epoch: epoch, decoyIdx: UInt16(d), length: perShardLen))
    }

    // 4. Keyed physical slot permutation + optional hybrid codebook wrapping
    let slotMap = keyedPermutation(
        domain: slotPermDomain,
        scheduleKey: scheduleKey,
        epoch: epoch,
        round: 0,
        count: totalN
    )

    var shards: [PreparedShard] = []
    shards.reserveCapacity(totalN)
    for (slotIdx, logicalIdx) in slotMap.enumerated() {
        let role = classifyLogical(logicalIdx, realN: realN, parityN: parityN)
        let rawBody: Data
        switch role {
        case .data(let i): rawBody = realData[i]
        case .parity(let p): rawBody = parityData[p]
        case .decoy(let d): rawBody = decoyData[d]
        }
        let wrapped: Data = encryption.isEncrypted
            ? codebook.wrapShard(
                scheduleKey: scheduleKey,
                epoch: epoch,
                slotIndex: UInt16(slotIdx),
                stripeSize: stripeSize,
                raw: rawBody
            )
            : rawBody
        let (s3Key, contentType) = codebook.deriveObjectKey(
            scheduleKey: scheduleKey,
            namespace: namespace,
            epoch: epoch,
            slotIndex: UInt16(slotIdx)
        )
        let hash = BLAKE3.hash(wrapped)
        shards.append(PreparedShard(
            slotIndex: UInt16(slotIdx),
            s3Key: s3Key,
            contentType: contentType,
            bytes: wrapped,
            blake3Hash: hash,
            role: role
        ))
    }

    let rootHash = computeShardRootHash(shards)
    return ShardBatch(
        shards: shards,
        shardRootHash: rootHash,
        perShardWrappedLen: shards[0].bytes.count
    )
}

public func planEpochSlots(
    geometry: ShardGeometry,
    codebook: Codebook,
    scheduleKey: Data,
    namespace: String,
    epoch: UInt64
) throws -> [PlannedSlot] {
    try geometry.validate()
    let realN = Int(geometry.real_shards)
    let parityN = Int(geometry.rs_parity_shards)
    let totalN = Int(geometry.shardCount)
    let slotMap = keyedPermutation(
        domain: slotPermDomain,
        scheduleKey: scheduleKey,
        epoch: epoch,
        round: 0,
        count: totalN
    )

    var out: [PlannedSlot] = []
    out.reserveCapacity(totalN)
    for (slotIdx, logicalIdx) in slotMap.enumerated() {
        let role = classifyLogical(logicalIdx, realN: realN, parityN: parityN)
        let (s3Key, contentType) = codebook.deriveObjectKey(
            scheduleKey: scheduleKey,
            namespace: namespace,
            epoch: epoch,
            slotIndex: UInt16(slotIdx)
        )
        out.append(PlannedSlot(slotIndex: UInt16(slotIdx), s3Key: s3Key, contentType: contentType, role: role))
    }
    return out
}

public func recoverAontPackageWithStats(
    downloaded: [UInt16: Data],
    aontLen: Int,
    geometry: ShardGeometry,
    codebook: Codebook,
    scheduleKey: Data,
    epoch: UInt64,
    expectedRootHash: Data? = nil,
    encryption: EncryptionMode = .u5sv1
) throws -> (Data, RecoveryStats) {
    try geometry.validate()
    let realN = Int(geometry.real_shards)
    let parityN = Int(geometry.rs_parity_shards)
    let codedN = realN + parityN
    let totalN = Int(geometry.shardCount)
    let stripeSize = geometry.stripe_size

    if parityN == 0, let expectedRoot = expectedRootHash, downloaded.count == totalN {
        var h = BLAKE3(deriveKeyContext: shardRootDomain)
        for slotIdx in 0..<totalN {
            guard let bytes = downloaded[UInt16(slotIdx)] else {
                throw ShardVeilError.shardFailure("missing shard at slot \(slotIdx)")
            }
            h.update(uint16BE(UInt16(slotIdx)))
            h.update(BLAKE3.hash(bytes))
        }
        let actualRoot = h.finalize()
        guard constantTimeEqual(actualRoot, expectedRoot) else {
            throw ShardVeilError.shardFailure("shard root hash commitment mismatch")
        }
    }

    if !encryption.isEncrypted && geometry.isSingleObject {
        guard let raw = downloaded[0] else {
            throw ShardVeilError.shardFailure("missing required single payload object (slot 0)")
        }
        guard raw.count == aontLen else {
            throw ShardVeilError.shardFailure("single plaintext object length mismatch (\(raw.count) != \(aontLen))")
        }
        var stats = RecoveryStats()
        stats.validCodedShards = 1
        return (raw, stats)
    }

    let slotMap = keyedPermutation(
        domain: slotPermDomain,
        scheduleKey: scheduleKey,
        epoch: epoch,
        round: 0,
        count: totalN
    )

    var codedOpt = [Data?](repeating: nil, count: codedN)
    var expectedBodyLen: Int?
    var stats = RecoveryStats()

    for (slotIdx, logicalIdx) in slotMap.enumerated() {
        let slotU16 = UInt16(slotIdx)
        let role = classifyLogical(logicalIdx, realN: realN, parityN: parityN)

        switch role {
        case .data(let idx), .parity(let idx):
            let codedPos: Int
            if case .data = role { codedPos = idx } else { codedPos = realN + idx }
            guard let wrapped = downloaded[slotU16] else {
                stats.missingOrCorruptCoded += 1
                if parityN == 0 {
                    throw ShardVeilError.shardFailure("missing required real shard (slot \(slotU16))")
                }
                continue
            }
            do {
                let raw: Data = encryption.isEncrypted
                    ? try codebook.unwrapShard(
                        scheduleKey: scheduleKey,
                        epoch: epoch,
                        slotIndex: slotU16,
                        stripeSize: stripeSize,
                        wrapped: wrapped
                    )
                    : wrapped
                guard !raw.isEmpty && raw.count % stripeSize == 0 else {
                    if parityN > 0 {
                        stats.missingOrCorruptCoded += 1
                        continue
                    }
                    throw ShardVeilError.shardFailure("unwrapped shard length not stripe-aligned")
                }
                if let prev = expectedBodyLen {
                    if raw.count != prev {
                        stats.missingOrCorruptCoded += 1
                        if parityN == 0 {
                            throw ShardVeilError.shardFailure("inconsistent shard lengths")
                        }
                        continue
                    }
                } else {
                    expectedBodyLen = raw.count
                }
                codedOpt[codedPos] = raw
                stats.validCodedShards += 1
            } catch {
                if parityN > 0 {
                    stats.missingOrCorruptCoded += 1
                } else {
                    throw error
                }
            }

        case .decoy(let decoyIdx):
            if let decoyWrapped = downloaded[slotU16] {
                do {
                    let decoyRaw: Data = encryption.isEncrypted
                        ? try codebook.unwrapShard(
                            scheduleKey: scheduleKey,
                            epoch: epoch,
                            slotIndex: slotU16,
                            stripeSize: stripeSize,
                            wrapped: decoyWrapped
                        )
                        : decoyWrapped
                    let expectedDecoy = generateDecoyBody(
                        scheduleKey: scheduleKey,
                        epoch: epoch,
                        decoyIdx: UInt16(decoyIdx),
                        length: decoyRaw.count
                    )
                    guard constantTimeEqual(decoyRaw, expectedDecoy) else {
                        throw ShardVeilError.shardFailure("decoy shard at slot \(slotU16) was tampered with")
                    }
                    stats.decoysVerified += 1
                } catch {
                    if parityN == 0 { throw error }
                }
            }
        }
    }

    guard stats.validCodedShards >= realN else {
        throw ShardVeilError.shardFailure(
            "insufficient valid coded shards (\(stats.validCodedShards) < \(realN))"
        )
    }

    let missingDataCount = codedOpt[0..<realN].filter { $0 == nil }.count
    if missingDataCount > 0 {
        guard parityN > 0 else {
            throw ShardVeilError.shardFailure("missing \(missingDataCount) data shards with RS disabled")
        }
        let rs = try ReedSolomonGF256(dataShards: realN, parityShards: parityN)
        try rs.reconstructData(&codedOpt)
        stats.rsReconstructedDataShards = missingDataCount
    }

    guard let perShardLen = expectedBodyLen else {
        throw ShardVeilError.shardFailure("no valid coded shards decoded")
    }
    let rounds = perShardLen / stripeSize
    let totalRealBytes = perShardLen * realN
    guard aontLen <= totalRealBytes else {
        throw ShardVeilError.shardFailure("declared aont_len exceeds interleaved capacity")
    }

    let dataArrays = (0..<realN).map { Array(codedOpt[$0]!) }
    var reconstructed = [UInt8](repeating: 0, count: totalRealBytes)
    for round in 0..<rounds {
        let perm = keyedPermutation(
            domain: stripePermDomain,
            scheduleKey: scheduleKey,
            epoch: epoch,
            round: UInt64(round),
            count: realN
        )
        let roundOffset = round * realN * stripeSize
        let shardOffset = round * stripeSize
        for (k, sourceReal) in perm.enumerated() {
            let dstStart = roundOffset + k * stripeSize
            let src = dataArrays[sourceReal]
            for b in 0..<stripeSize {
                reconstructed[dstStart + b] = src[shardOffset + b]
            }
        }
    }

    return (Data(reconstructed.prefix(aontLen)), stats)
}

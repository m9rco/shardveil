import CryptoKit
import Foundation

// MARK: - Dynamic AIMD Rate Controller & 60s Bandwidth Cost Guard

public struct RateTelemetry: Equatable, Sendable {
    public let currentRps: Double
    public let bytesLastMinute: UInt64
    public let totalRequests: UInt64
    public let totalBytes: UInt64
    public let throttleEvents: UInt64
}

public actor DynamicRateController {
    public let config: DynamicRateConfig
    private var currentRps: Double
    private var nextSlot: Date
    private var cooldownUntil: Date?
    private var byteWindow: [(Date, UInt64)] = []
    private var windowBytes: UInt64 = 0
    private var totalRequests: UInt64 = 0
    private var totalBytes: UInt64 = 0
    private var throttleEvents: UInt64 = 0

    public init(config: DynamicRateConfig) {
        self.config = config
        let lo = max(config.minRps, 0.2)
        let hi = max(config.maxRps, lo)
        self.currentRps = min(max(config.initialRps, lo), hi)
        self.nextSlot = Date()
    }

    private func pruneWindow(now: Date) {
        let cutoff = now.addingTimeInterval(-60.0)
        while let first = byteWindow.first, first.0 <= cutoff {
            byteWindow.removeFirst()
            windowBytes = windowBytes >= first.1 ? windowBytes - first.1 : 0
        }
    }

    public func acquire(estimatedBytes: UInt64) async {
        guard config.enabled else { return }
        while true {
            let now = Date()
            pruneWindow(now: now)

            if let until = cooldownUntil {
                if until > now {
                    let wait = until.timeIntervalSince(now)
                    try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
                    continue
                } else {
                    cooldownUntil = nil
                }
            }

            if let limit = config.maxBytesPerMinute,
               windowBytes &+ estimatedBytes > limit,
               let oldest = byteWindow.first
            {
                let expires = oldest.0.addingTimeInterval(60.0)
                let wait = min(max(expires.timeIntervalSince(now), 0.025), 5.0)
                try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
                continue
            }

            let interval = 1.0 / max(currentRps, 0.2)
            if nextSlot > now {
                let wait = nextSlot.timeIntervalSince(now)
                nextSlot = nextSlot.addingTimeInterval(interval)
                totalRequests += 1
                try? await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
                return
            } else {
                nextSlot = now.addingTimeInterval(interval)
                totalRequests += 1
                return
            }
        }
    }

    public func recordSuccess(rttMs: UInt64, transferredBytes: UInt64) {
        let now = Date()
        pruneWindow(now: now)
        if transferredBytes > 0 {
            byteWindow.append((now, transferredBytes))
            windowBytes &+= transferredBytes
            totalBytes &+= transferredBytes
        }
        guard config.enabled else { return }
        if rttMs > config.rttHighWatermarkMs {
            currentRps = max(currentRps * 0.85, config.minRps)
        } else {
            currentRps = min(currentRps + config.aimdAddRps, config.maxRps)
        }
    }

    public func recordThrottle(retryAfterSecs: TimeInterval?) {
        throttleEvents += 1
        guard config.enabled else { return }
        let factor = min(max(config.aimdDecreaseFactor, 0.1), 0.9)
        currentRps = max(currentRps * factor, config.minRps)
        let cooldown = retryAfterSecs ?? 0.5
        let target = Date().addingTimeInterval(cooldown)
        if let prev = cooldownUntil {
            cooldownUntil = max(prev, target)
        } else {
            cooldownUntil = target
        }
    }

    public func telemetry() -> RateTelemetry {
        pruneWindow(now: Date())
        return RateTelemetry(
            currentRps: currentRps,
            bytesLastMinute: windowBytes,
            totalRequests: totalRequests,
            totalBytes: totalBytes,
            throttleEvents: throttleEvents
        )
    }
}

// MARK: - S3 Config & REST Client

public struct S3Config: Codable, Equatable, Hashable, Sendable {
    public var provider: CloudProvider
    public var endpoint: String
    public var bucket: String
    public var region: String
    public var accessKey: String
    public var secretKey: String
    public var forcePathStyle: Bool

    public init(
        provider: CloudProvider = .r2,
        endpoint: String,
        bucket: String,
        region: String,
        accessKey: String,
        secretKey: String,
        forcePathStyle: Bool? = nil
    ) {
        self.provider = provider
        self.endpoint = endpoint
        self.bucket = bucket
        self.region = region
        self.accessKey = accessKey
        self.secretKey = secretKey
        self.forcePathStyle = forcePathStyle ?? provider.defaultForcePathStyle
    }
}

public enum PutCondition: Equatable, Sendable {
    case none
    case ifNoneMatchStar
    case ifMatch(String)
}

public enum PutOutcomeStatus: Equatable, Sendable {
    case createdOrUpdated
    case preconditionFailed
}

public struct PutOutcome: Sendable {
    public let status: PutOutcomeStatus
    public let etag: String
}

public struct S3Object: Sendable {
    public let key: String
    public let body: Data
    public let etag: String
    public let contentType: String?
}

public final class S3Client: Sendable {
    public let config: S3Config
    public let rateController: DynamicRateController
    private let session: URLSession
    private let baseURL: URL

    public init(config: S3Config, rateConfig: DynamicRateConfig = .default, session: URLSession? = nil) throws {
        guard let url = URL(string: config.endpoint), url.host != nil else {
            throw ShardVeilError.s3Error(status: 0, message: "invalid S3 endpoint URL: \(config.endpoint)")
        }
        self.config = config
        self.baseURL = url
        self.rateController = DynamicRateController(config: rateConfig)
        if let session {
            self.session = session
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 30
            cfg.timeoutIntervalForResource = 120
            cfg.httpMaximumConnectionsPerHost = 8
            self.session = URLSession(configuration: cfg)
        }
    }

    private func buildTarget(bucket: String?, key: String?, query: String) throws -> (URL, String, String) {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false),
              let baseHost = comps.host
        else {
            throw ShardVeilError.s3Error(status: 0, message: "S3 endpoint missing host")
        }

        let scheme = (comps.scheme ?? "https").lowercased()
        let explicitPort: Int?
        if let p = comps.port {
            if (scheme == "http" && p == 80) || (scheme == "https" && p == 443) {
                explicitPort = nil
            } else {
                explicitPort = p
            }
        } else {
            explicitPort = nil
        }

        let hostHeader: String
        let rawPath: String
        if let b = bucket, !config.forcePathStyle {
            let vhost = "\(b).\(baseHost)"
            comps.host = vhost
            hostHeader = explicitPort.map { "\(vhost):\($0)" } ?? vhost
            rawPath = key.map { "/\(SigV4.encodeKeyPath($0))" } ?? "/"
        } else if let b = bucket {
            hostHeader = explicitPort.map { "\(baseHost):\($0)" } ?? baseHost
            if let k = key {
                rawPath = "/\(SigV4.awsUriEncode(b))/\(SigV4.encodeKeyPath(k))"
            } else {
                rawPath = "/\(SigV4.awsUriEncode(b))"
            }
        } else {
            hostHeader = explicitPort.map { "\(baseHost):\($0)" } ?? baseHost
            rawPath = "/"
        }

        comps.percentEncodedPath = rawPath
        comps.percentEncodedQuery = query.isEmpty ? nil : query
        guard let finalURL = comps.url else {
            throw ShardVeilError.s3Error(status: 0, message: "failed to construct S3 request URL")
        }
        return (finalURL, hostHeader, rawPath)
    }

    private func sendSigned(
        method: String,
        bucket: String?,
        key: String?,
        query: String,
        extraHeaders: [(String, String)],
        body: Data
    ) async throws -> (HTTPURLResponse, Data) {
        let (url, hostHeader, rawPath) = try buildTarget(bucket: bucket, key: key, query: query)
        let payloadHash = SigV4.sha256Hex(body)
        let maxRetries = 4

        for attempt in 0..<maxRetries {
            await rateController.acquire(estimatedBytes: UInt64(body.count))
            let started = Date()

            let signed = SigV4.signRequest(
                method: method,
                rawPath: rawPath,
                rawQuery: query,
                hostHeader: hostHeader,
                extraHeaders: extraHeaders,
                payloadSha256: payloadHash,
                accessKey: config.accessKey,
                secretKey: config.secretKey,
                region: config.region
            )

            var req = URLRequest(url: url)
            req.httpMethod = method
            req.setValue(hostHeader, forHTTPHeaderField: "Host")
            req.setValue(signed.amzDate, forHTTPHeaderField: "x-amz-date")
            req.setValue(signed.contentSha256, forHTTPHeaderField: "x-amz-content-sha256")
            req.setValue(signed.authorization, forHTTPHeaderField: "Authorization")
            for (k, v) in extraHeaders {
                req.setValue(v, forHTTPHeaderField: k)
            }
            if !body.isEmpty || method == "PUT" || method == "POST" {
                req.httpBody = body
            }

            let (respData, rawResp) = try await session.data(for: req)
            guard let httpResp = rawResp as? HTTPURLResponse else {
                throw ShardVeilError.s3Error(status: 0, message: "non-HTTP response from S3 endpoint")
            }

            let status = httpResp.statusCode
            let rttMs = UInt64(max(0, Date().timeIntervalSince(started) * 1000.0))

            if status == 429 || status == 503 {
                let retryHeader = httpResp.value(forHTTPHeaderField: "Retry-After")
                let retryAfter = retryHeader.flatMap { TimeInterval($0.trimmingCharacters(in: .whitespaces)) }
                await rateController.recordThrottle(retryAfterSecs: retryAfter)
                if attempt + 1 < maxRetries {
                    let backoff = retryAfter ?? (0.12 * Double(1 << attempt))
                    try? await Task.sleep(nanoseconds: UInt64(backoff * 1_000_000_000))
                    continue
                }
                return (httpResp, respData)
            }
            if status == 500 && attempt + 1 < maxRetries {
                let backoff = 0.1 * Double(1 << attempt)
                try? await Task.sleep(nanoseconds: UInt64(backoff * 1_000_000_000))
                continue
            }

            await rateController.recordSuccess(
                rttMs: rttMs,
                transferredBytes: UInt64(body.count + respData.count)
            )
            return (httpResp, respData)
        }
        throw ShardVeilError.s3Error(status: 503, message: "S3 \(method) \(rawPath) exhausted retries")
    }

    public func headBucket() async throws -> Bool {
        let (resp, _) = try await sendSigned(
            method: "HEAD",
            bucket: config.bucket,
            key: nil,
            query: "",
            extraHeaders: [],
            body: Data()
        )
        if (200..<300).contains(resp.statusCode) { return true }
        if resp.statusCode == 404 { return false }
        throw ShardVeilError.s3Error(status: resp.statusCode, message: "HeadBucket failed")
    }

    public func createBucket() async throws {
        let (resp, data) = try await sendSigned(
            method: "PUT",
            bucket: config.bucket,
            key: nil,
            query: "",
            extraHeaders: [],
            body: Data()
        )
        if (200..<300).contains(resp.statusCode) || resp.statusCode == 409 {
            return
        }
        let bodyText = String(data: data, encoding: .utf8) ?? ""
        throw ShardVeilError.s3Error(status: resp.statusCode, message: "CreateBucket failed: \(bodyText)")
    }

    public func ensureBucket() async throws {
        if try await headBucket() { return }
        try await createBucket()
    }

    public func putObject(
        key: String,
        body: Data,
        contentType: String = "application/octet-stream",
        condition: PutCondition = .none
    ) async throws -> PutOutcome {
        var headers: [(String, String)] = [("content-type", contentType)]
        switch condition {
        case .none: break
        case .ifNoneMatchStar: headers.append(("if-none-match", "*"))
        case .ifMatch(let etag): headers.append(("if-match", etag))
        }

        let (resp, data) = try await sendSigned(
            method: "PUT",
            bucket: config.bucket,
            key: key,
            query: "",
            extraHeaders: headers,
            body: body
        )
        if resp.statusCode == 412 || resp.statusCode == 409 {
            return PutOutcome(status: .preconditionFailed, etag: "")
        }
        guard (200..<300).contains(resp.statusCode) else {
            let msg = String(data: data, encoding: .utf8) ?? ""
            throw ShardVeilError.s3Error(status: resp.statusCode, message: "PutObject '\(key)' failed: \(msg)")
        }
        let etag = resp.value(forHTTPHeaderField: "ETag") ?? ""
        return PutOutcome(status: .createdOrUpdated, etag: etag)
    }

    public func getObject(key: String, ifNoneMatch: String? = nil) async throws -> S3Object? {
        var headers: [(String, String)] = []
        if let etag = ifNoneMatch {
            headers.append(("if-none-match", etag))
        }
        let (resp, data) = try await sendSigned(
            method: "GET",
            bucket: config.bucket,
            key: key,
            query: "",
            extraHeaders: headers,
            body: Data()
        )
        if resp.statusCode == 404 || resp.statusCode == 304 {
            return nil
        }
        guard (200..<300).contains(resp.statusCode) else {
            let msg = String(data: data, encoding: .utf8) ?? ""
            throw ShardVeilError.s3Error(status: resp.statusCode, message: "GetObject '\(key)' failed: \(msg)")
        }
        let etag = resp.value(forHTTPHeaderField: "ETag") ?? ""
        let ct = resp.value(forHTTPHeaderField: "Content-Type")
        return S3Object(key: key, body: data, etag: etag, contentType: ct)
    }

    public func deleteObjects(keys: [String]) async throws {
        guard !keys.isEmpty else { return }
        var xml = "<Delete><Quiet>true</Quiet>"
        for key in keys {
            xml += "<Object><Key>\(xmlEscape(key))</Key></Object>"
        }
        xml += "</Delete>"
        let body = Data(xml.utf8)
        let md5 = Data(Insecure.MD5.hash(data: body)).base64EncodedString()
        let (resp, data) = try await sendSigned(
            method: "POST",
            bucket: config.bucket,
            key: nil,
            query: "delete=",
            extraHeaders: [
                ("content-type", "application/xml"),
                ("content-md5", md5),
            ],
            body: body
        )
        guard (200..<300).contains(resp.statusCode) else {
            let msg = String(data: data, encoding: .utf8) ?? ""
            throw ShardVeilError.s3Error(status: resp.statusCode, message: "DeleteObjects failed: \(msg)")
        }
    }

    private func xmlEscape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&apos;")
    }
}

// MARK: - Multi-Bucket Horizontal Shard Router

private let bucketRouteCodedDomain = "shardveil-bucket-route-coded-v1"
private let bucketRouteDecoyDomain = "shardveil-bucket-route-decoy-v1"

public struct BucketTarget: Sendable {
    public let name: String
    public let s3: S3Client
    public let weight: Int
    public let mirrorIdex: Bool

    public init(name: String, s3: S3Client, weight: Int = 1, mirrorIdex: Bool = true) {
        self.name = name
        self.s3 = s3
        self.weight = max(1, weight)
        self.mirrorIdex = mirrorIdex
    }
}

public struct FetchedIdex: Sendable {
    public let bucketIndex: Int
    public let bucketName: String
    public let etag: String
    public let rawBytes: Data
    public let magic: IdexMagic
    public let document: IdexDocument
}

public struct BucketRouter: Sendable {
    public let targets: [BucketTarget]
    public let policy: RoutingPolicy

    public init(targets: [BucketTarget], policy: RoutingPolicy = .keyedSpread) throws {
        guard !targets.isEmpty else {
            throw ShardVeilError.shardFailure("BucketRouter requires at least one bucket target")
        }
        self.targets = targets
        self.policy = policy
    }

    public static func single(_ s3: S3Client) -> BucketRouter {
        try! BucketRouter(
            targets: [BucketTarget(name: s3.config.bucket, s3: s3, weight: 1, mirrorIdex: true)],
            policy: .keyedSpread
        )
    }

    public var primary: S3Client { targets[0].s3 }
    public var bucketCount: Int { targets.count }

    /// Deterministically maps each physical slot `0..<slots.count` to a bucket index `0..<targets.count`
    /// identically to Rust `shardveil-core::routing::BucketRouter::route_slots`.
    public func routeSlots(scheduleKey: Data, epoch: UInt64, slots: [PlannedSlot]) -> [Int] {
        let m = targets.count
        if m == 1 {
            return [Int](repeating: 0, count: slots.count)
        }
        var assignment = [Int](repeating: 0, count: slots.count)
        switch policy {
        case .roundRobin:
            for slot in slots {
                assignment[Int(slot.slotIndex)] = Int(slot.slotIndex) % m
            }
        case .weighted:
            var ring: [Int] = []
            for (bIdx, t) in targets.enumerated() {
                for _ in 0..<t.weight { ring.append(bIdx) }
            }
            let perm = keyedPermutation(
                domain: bucketRouteCodedDomain,
                scheduleKey: scheduleKey,
                epoch: epoch,
                round: 0,
                count: slots.count
            )
            for (rank, slotPos) in perm.enumerated() {
                assignment[slotPos] = ring[rank % ring.count]
            }
        case .keyedSpread:
            let codedSlots = slots.filter { $0.role.isCoded }.map { Int($0.slotIndex) }
            let decoySlots = slots.filter { $0.role.isDecoy }.map { Int($0.slotIndex) }

            let codedPerm = keyedPermutation(
                domain: bucketRouteCodedDomain,
                scheduleKey: scheduleKey,
                epoch: epoch,
                round: 1,
                count: codedSlots.count
            )
            let bucketOffsetCoded = keyedPermutation(
                domain: bucketRouteCodedDomain,
                scheduleKey: scheduleKey,
                epoch: epoch,
                round: 2,
                count: m
            )
            for (rank, idxInCoded) in codedPerm.enumerated() {
                assignment[codedSlots[idxInCoded]] = bucketOffsetCoded[rank % m]
            }

            let decoyPerm = keyedPermutation(
                domain: bucketRouteDecoyDomain,
                scheduleKey: scheduleKey,
                epoch: epoch,
                round: 3,
                count: decoySlots.count
            )
            let bucketOffsetDecoy = keyedPermutation(
                domain: bucketRouteDecoyDomain,
                scheduleKey: scheduleKey,
                epoch: epoch,
                round: 4,
                count: m
            )
            for (rank, idxInDecoy) in decoyPerm.enumerated() {
                assignment[decoySlots[idxInDecoy]] = bucketOffsetDecoy[rank % m]
            }
        }
        return assignment
    }

    public func fetchLatestIdex(
        idexKey: String,
        channelRootKey: Data,
        channelId: String,
        ifNoneMatchPrimary: String? = nil,
        allowPlaintext: Bool = false
    ) async throws -> FetchedIdex? {
        if targets.count == 1 {
            guard let obj = try await targets[0].s3.getObject(key: idexKey, ifNoneMatch: ifNoneMatchPrimary) else {
                return nil
            }
            let magic = try peekIdexMagic(obj.body)
            let doc = try decodeIdex(
                raw: obj.body,
                channelRootKey: channelRootKey,
                channelId: channelId,
                allowPlaintext: allowPlaintext
            )
            return FetchedIdex(
                bucketIndex: 0,
                bucketName: targets[0].name,
                etag: obj.etag,
                rawBytes: obj.body,
                magic: magic,
                document: doc
            )
        }

        var best: FetchedIdex?
        var reachableMirrors = 0
        var lastError: Error?

        for (idx, target) in targets.enumerated() {
            if idx != 0 && !target.mirrorIdex { continue }
            do {
                if let obj = try await target.s3.getObject(key: idexKey) {
                    reachableMirrors += 1
                    if let magic = try? peekIdexMagic(obj.body),
                       let doc = try? decodeIdex(
                           raw: obj.body,
                           channelRootKey: channelRootKey,
                           channelId: channelId,
                           allowPlaintext: allowPlaintext
                       )
                    {
                        if best == nil || doc.current.epoch > best!.document.current.epoch {
                            best = FetchedIdex(
                                bucketIndex: idx,
                                bucketName: target.name,
                                etag: obj.etag,
                                rawBytes: obj.body,
                                magic: magic,
                                document: doc
                            )
                        }
                    }
                } else {
                    reachableMirrors += 1
                }
            } catch {
                lastError = error
            }
        }

        if best == nil && reachableMirrors == 0 {
            if let err = lastError { throw err }
            throw ShardVeilError.s3Error(status: 503, message: "no reachable S3 bucket for .idex lookup")
        }
        return best
    }

    public func commitIdexAtomic(
        idexKey: String,
        encodedIdex: Data,
        casCondition: PutCondition
    ) async throws -> (PutOutcomeStatus, String, Int) {
        let primaryRes = try await targets[0].s3.putObject(
            key: idexKey,
            body: encodedIdex,
            contentType: "application/octet-stream",
            condition: casCondition
        )
        if primaryRes.status == .preconditionFailed {
            return (.preconditionFailed, "", 0)
        }

        var mirrorsWritten = 1
        for target in targets.dropFirst() where target.mirrorIdex {
            if let res = try? await target.s3.putObject(
                key: idexKey,
                body: encodedIdex,
                contentType: "application/octet-stream",
                condition: .none
            ), res.status == .createdOrUpdated {
                mirrorsWritten += 1
            }
        }
        return (.createdOrUpdated, primaryRes.etag, mirrorsWritten)
    }
}

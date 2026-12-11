import Foundation

public struct ChannelOptions: Sendable {
    public var channelId: String
    public var namespace: String
    public var psk: Data?
    public var geometry: ShardGeometry
    public var codebook: Codebook
    public var idexMagic: IdexMagic?
    public var pacing: PacingConfig
    public var pruneOldEpochs: Bool

    public init(
        channelId: String,
        namespace: String = "",
        psk: Data? = nil,
        mode: OperationMode = .balanced,
        codebook: Codebook = .builtin,
        idexMagic: IdexMagic? = nil,
        pruneOldEpochs: Bool = true
    ) {
        let bundle = mode.bundle
        self.channelId = channelId
        self.namespace = namespace
        self.psk = psk
        self.geometry = bundle.geometry
        self.codebook = codebook
        self.idexMagic = idexMagic
        self.pacing = bundle.pacing
        self.pruneOldEpochs = pruneOldEpochs
    }
}

public struct SendReceipt: Sendable {
    public let epoch: UInt64
    public let generation: UInt64
    public let envelopeId: Data
    public let idexMagic: IdexMagic
    public let idexEtag: String
    public let totalShardsSent: Int
    public let realShards: UInt16
    public let rsParityShards: UInt16
    public let decoyShards: UInt16
    public let bucketsUsed: Int
    public let idexMirrorsWritten: Int
    public let perShardBytes: Int
    public let elapsedMs: Int
    public let casRetries: Int
}

public struct IdexInspection: Sendable {
    public let s3Key: String
    public let bucketName: String
    public let etag: String
    public let rawBytesLen: Int
    public let magic: IdexMagic
    public let document: IdexDocument
}

public struct ReceivedEnvelope: Sendable {
    public let epoch: UInt64
    public let magic: IdexMagic
    public let message: PlainMessage
    public let shardsFetched: Int
    public let decoysVerified: Int
    public let rsReconstructed: Int
    public let missingOrCorrupt: Int
}

/// High-level multi-cloud E2E ShardVeil channel interoperable with the Rust `shardveil` CLI.
public final class ShardVeilChannel: Sendable {
    private static let maxCasRetries = 8

    public let router: BucketRouter
    public let local: IdentityKeyPair
    public let peer: PublicIdentity
    public let channelRootKey: Data
    public let options: ChannelOptions

    public init(
        router: BucketRouter,
        local: IdentityKeyPair,
        peer: PublicIdentity,
        options: ChannelOptions
    ) throws {
        try options.geometry.validate()
        self.router = router
        self.local = local
        self.peer = peer
        self.channelRootKey = try deriveChannelRootKey(
            local: local,
            peer: peer,
            channelId: options.channelId,
            psk: options.psk
        )
        self.options = options
    }

    public convenience init(
        s3: S3Client,
        local: IdentityKeyPair,
        peer: PublicIdentity,
        options: ChannelOptions
    ) throws {
        try self.init(router: .single(s3), local: local, peer: peer, options: options)
    }

    public var idexKey: String { idexObjectKey(namespace: options.namespace) }

    public func inspectIdex() async throws -> IdexInspection? {
        guard let fetched = try await router.fetchLatestIdex(
            idexKey: idexKey,
            channelRootKey: channelRootKey,
            channelId: options.channelId
        ) else {
            return nil
        }
        return IdexInspection(
            s3Key: idexKey,
            bucketName: fetched.bucketName,
            etag: fetched.etag,
            rawBytesLen: fetched.rawBytes.count,
            magic: fetched.magic,
            document: fetched.document
        )
    }

    public func send(
        kind: MessageKind = .text,
        plaintext: Data,
        extensions: [IdexExtensionTlv] = []
    ) async throws -> SendReceipt {
        let started = Date()
        let key = idexKey

        for casAttempt in 0..<Self.maxCasRetries {
            let prevFetched = try await router.fetchLatestIdex(
                idexKey: key,
                channelRootKey: channelRootKey,
                channelId: options.channelId
            )

            let prevDoc: IdexDocument?
            let prevRaw: Data?
            let casCondition: PutCondition
            let nextEpoch: UInt64
            let targetMagic: IdexMagic

            if let prev = prevFetched {
                prevDoc = prev.document
                prevRaw = prev.rawBytes
                targetMagic = options.idexMagic ?? prev.magic
                nextEpoch = prev.document.current.epoch + 1
                casCondition = prev.bucketIndex == 0 ? .ifMatch(prev.etag) : .none
            } else {
                prevDoc = nil
                prevRaw = nil
                targetMagic = options.idexMagic ?? .sv5mp
                nextEpoch = 1
                casCondition = .ifNoneMatchStar
            }

            // 1. Inner U5SV1 double-layer AEAD + Ed25519 signature
            let (u5sv1Env, envelopeId) = try U5SV1.seal(
                sender: local,
                recipient: peer,
                channelId: options.channelId,
                epoch: nextEpoch,
                seq: nextEpoch,
                kind: kind,
                plaintext: plaintext,
                psk: options.psk
            )

            // 2. All-or-Nothing Transform
            let aontPkg = try AONT.encode(u5sv1Env)

            // 3. Epoch schedule key + N-1 shard synthesis
            let mixSalt = try randomBytes(16)
            let scheduleKey = deriveEpochScheduleKey(
                channelRootKey: channelRootKey,
                channelId: options.channelId,
                epoch: nextEpoch,
                envelopeId: envelopeId,
                mixSalt: mixSalt
            )
            let batch = try buildShardBatch(
                aontPackage: aontPkg,
                geometry: options.geometry,
                codebook: options.codebook,
                scheduleKey: scheduleKey,
                namespace: options.namespace,
                epoch: nextEpoch
            )
            let planned = try planEpochSlots(
                geometry: options.geometry,
                codebook: options.codebook,
                scheduleKey: scheduleKey,
                namespace: options.namespace,
                epoch: nextEpoch
            )
            let routes = router.routeSlots(scheduleKey: scheduleKey, epoch: nextEpoch, slots: planned)

            // 4. Shuffled, concurrency-bounded, jittered multi-bucket upload
            let work = batch.shards.map { shard in (routes[Int(shard.slotIndex)], shard) }
            _ = try await runPacedBatch(items: work, pacing: options.pacing) { [router] (pair: (Int, PreparedShard)) -> Void in
                let (bIdx, shard) = pair
                let target = router.targets[bIdx]
                let outcome = try await target.s3.putObject(
                    key: shard.s3Key,
                    body: shard.bytes,
                    contentType: shard.contentType,
                    condition: .none
                )
                guard outcome.status == .createdOrUpdated else {
                    throw ShardVeilError.s3Error(status: 412, message: "unexpected precondition failure on shard \(shard.s3Key)")
                }
            }

            // 5. Commit settle jitter
            let settleNs = options.pacing.sampleCommitSettleNs()
            if settleNs > 0 {
                try await Task.sleep(nanoseconds: settleNs)
            }

            // 6. Atomic `.idex` pointer CAS commit + mirror replication
            let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
            let commit = EpochCommit(
                epoch: nextEpoch,
                committedAtMs: nowMs,
                envelopeId: envelopeId,
                mixSalt: mixSalt,
                aontLen: aontPkg.count,
                geometry: options.geometry,
                codebookId: options.codebook.id,
                shardRootHash: batch.shardRootHash
            )

            let nextDoc: IdexDocument
            if let pdoc = prevDoc, let praw = prevRaw {
                nextDoc = try IdexDocument.advance(
                    prevDoc: pdoc,
                    prevRawBytes: praw,
                    nextMagic: targetMagic,
                    nextCommit: commit,
                    extensions: extensions
                )
            } else {
                var g = IdexDocument.genesis(magic: targetMagic, commit: commit)
                if targetMagic.supportsTlvExtensions {
                    g.extensions = extensions
                }
                nextDoc = g
            }

            let encodedIdex = try encodeIdex(
                doc: nextDoc,
                channelRootKey: channelRootKey,
                channelId: options.channelId
            )
            let (status, etag, mirrorsWritten) = try await router.commitIdexAtomic(
                idexKey: key,
                encodedIdex: encodedIdex,
                casCondition: casCondition
            )

            if status == .preconditionFailed {
                var perBucket: [Int: [String]] = [:]
                for slot in planned {
                    perBucket[routes[Int(slot.slotIndex)], default: []].append(slot.s3Key)
                }
                for (bIdx, keys) in perBucket {
                    try? await router.targets[bIdx].s3.deleteObjects(keys: keys)
                }
                try? await Task.sleep(nanoseconds: options.pacing.sampleRetryBackoffNs(attempt: casAttempt))
                continue
            }

            // Bounded bucket hygiene: delete shard batches evicted outside the `.idex` sliding window
            if options.pruneOldEpochs, let pdoc = prevDoc {
                let retainedMin = nextDoc.history.first?.epoch ?? nextDoc.current.epoch
                var perBucketPrune: [Int: [String]] = [:]
                let priorCommits = pdoc.history + [pdoc.current]
                for old in priorCommits where old.epoch < retainedMin {
                    let oldSched = deriveEpochScheduleKey(
                        channelRootKey: channelRootKey,
                        channelId: options.channelId,
                        epoch: old.epoch,
                        envelopeId: Data(old.envelope_id),
                        mixSalt: Data(old.mix_salt)
                    )
                    if let oldSlots = try? planEpochSlots(
                        geometry: old.geometry,
                        codebook: options.codebook,
                        scheduleKey: oldSched,
                        namespace: options.namespace,
                        epoch: old.epoch
                    ) {
                        let oldRoutes = router.routeSlots(scheduleKey: oldSched, epoch: old.epoch, slots: oldSlots)
                        for slot in oldSlots {
                            perBucketPrune[oldRoutes[Int(slot.slotIndex)], default: []].append(slot.s3Key)
                        }
                    }
                }
                for (bIdx, keys) in perBucketPrune {
                    try? await router.targets[bIdx].s3.deleteObjects(keys: keys)
                }
            }

            return SendReceipt(
                epoch: nextEpoch,
                generation: nextDoc.generation,
                envelopeId: envelopeId,
                idexMagic: targetMagic,
                idexEtag: etag,
                totalShardsSent: batch.shards.count,
                realShards: options.geometry.real_shards,
                rsParityShards: options.geometry.rs_parity_shards,
                decoyShards: options.geometry.decoy_shards,
                bucketsUsed: router.bucketCount,
                idexMirrorsWritten: mirrorsWritten,
                perShardBytes: batch.perShardWrappedLen,
                elapsedMs: Int(Date().timeIntervalSince(started) * 1000.0),
                casRetries: casAttempt
            )
        }
        throw ShardVeilError.idexFailure("failed to commit .idex atomically after \(Self.maxCasRetries) CAS retries")
    }

    public func receiveSince(
        afterEpoch: UInt64,
        lastEtag: String? = nil
    ) async throws -> (envelopes: [ReceivedEnvelope], highestEpoch: UInt64, latestEtag: String?) {
        guard let fetched = try await router.fetchLatestIdex(
            idexKey: idexKey,
            channelRootKey: channelRootKey,
            channelId: options.channelId,
            ifNoneMatchPrimary: lastEtag
        ) else {
            return ([], afterEpoch, lastEtag)
        }

        let pending = fetched.document.commitsAfter(afterEpoch)
        if pending.isEmpty {
            return ([], afterEpoch, fetched.etag)
        }

        var received: [ReceivedEnvelope] = []
        var highest = afterEpoch
        for commit in pending {
            let env = try await fetchAndOpenCommit(commit, magic: fetched.magic)
            highest = max(highest, commit.epoch)
            received.append(env)
        }
        return (received, highest, fetched.etag)
    }

    public func fetchAndOpenCommit(_ commit: EpochCommit, magic: IdexMagic) async throws -> ReceivedEnvelope {
        guard Data(commit.codebook_id) == options.codebook.id else {
            throw ShardVeilError.codebookFailure(
                "codebook mismatch: commit=\(Data(commit.codebook_id).hexString), local=\(options.codebook.idHex)"
            )
        }

        let scheduleKey = deriveEpochScheduleKey(
            channelRootKey: channelRootKey,
            channelId: options.channelId,
            epoch: commit.epoch,
            envelopeId: Data(commit.envelope_id),
            mixSalt: Data(commit.mix_salt)
        )
        let allSlots = try planEpochSlots(
            geometry: commit.geometry,
            codebook: options.codebook,
            scheduleKey: scheduleKey,
            namespace: options.namespace,
            epoch: commit.epoch
        )
        let routes = router.routeSlots(scheduleKey: scheduleKey, epoch: commit.epoch, slots: allSlots)
        let fetchList = options.pacing.fetchDecoys ? allSlots : allSlots.filter { !$0.isDecoy }
        let rsEnabled = commit.geometry.rs_parity_shards > 0

        let work = fetchList.map { slot in (routes[Int(slot.slotIndex)], slot) }
        let fetchedPairs = try await runPacedBatch(items: work, pacing: options.pacing) { [router] pair -> (UInt16, Data)? in
            let (bIdx, slot) = pair
            let target = router.targets[bIdx]
            do {
                if let obj = try await target.s3.getObject(key: slot.s3Key) {
                    return (slot.slotIndex, obj.body)
                } else if rsEnabled {
                    return nil
                } else {
                    throw ShardVeilError.shardFailure("missing S3 shard '\(slot.s3Key)' in bucket '\(target.name)'")
                }
            } catch {
                if rsEnabled { return nil }
                throw error
            }
        }

        var downloaded: [UInt16: Data] = [:]
        for case let (slotIdx, body)? in fetchedPairs {
            downloaded[slotIdx] = body
        }

        let expectedRoot: Data? = (options.pacing.fetchDecoys && !rsEnabled) ? Data(commit.shard_root_hash) : nil
        let (aontPkg, stats) = try recoverAontPackageWithStats(
            downloaded: downloaded,
            aontLen: commit.aont_len,
            geometry: commit.geometry,
            codebook: options.codebook,
            scheduleKey: scheduleKey,
            epoch: commit.epoch,
            expectedRootHash: expectedRoot
        )

        let u5sv1Env = try AONT.decode(aontPkg)
        let msg = try U5SV1.open(
            recipient: local,
            expectedSender: peer,
            channelId: options.channelId,
            psk: options.psk,
            envelope: u5sv1Env
        )
        guard msg.epoch == commit.epoch && msg.envelopeId == Data(commit.envelope_id) else {
            throw ShardVeilError.idexFailure("U5SV1 metadata mismatch with .idex commit")
        }

        return ReceivedEnvelope(
            epoch: commit.epoch,
            magic: magic,
            message: msg,
            shardsFetched: downloaded.count,
            decoysVerified: stats.decoysVerified,
            rsReconstructed: stats.rsReconstructedDataShards,
            missingOrCorrupt: stats.missingOrCorruptCoded
        )
    }
}

// MARK: - Bounded-Concurrency Paced Batch Execution

func runPacedBatch<T: Sendable, R: Sendable>(
    items: [T],
    pacing: PacingConfig,
    operation: @escaping @Sendable (T) async throws -> R
) async throws -> [R] {
    var list = items
    if pacing.shuffleOrder && list.count > 1 {
        list.shuffle()
    }
    let limit = max(1, pacing.maxConcurrency)
    return try await withThrowingTaskGroup(of: R.self) { group in
        var nextIdx = 0
        var results: [R] = []
        results.reserveCapacity(list.count)

        while nextIdx < min(limit, list.count) {
            let item = list[nextIdx]
            let stagger = nextIdx == 0 ? 0 : pacing.sampleShardJitterNs()
            nextIdx += 1
            group.addTask {
                if stagger > 0 { try await Task.sleep(nanoseconds: stagger) }
                return try await operation(item)
            }
        }

        while let val = try await group.next() {
            results.append(val)
            if nextIdx < list.count {
                let item = list[nextIdx]
                let stagger = pacing.sampleShardJitterNs()
                nextIdx += 1
                group.addTask {
                    if stagger > 0 { try await Task.sleep(nanoseconds: stagger) }
                    return try await operation(item)
                }
            }
        }
        return results
    }
}

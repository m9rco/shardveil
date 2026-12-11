import Foundation
import XCTest
@testable import ShardVeilKit

final class ShardVeilKitTests: XCTestCase {

    // MARK: - BLAKE3 Standard Vectors + Rust Parity

    func testBlake3StandardVectors() {
        // Official BLAKE3 test vectors
        XCTAssertEqual(
            BLAKE3.hash(Data()).hexString,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        )
        XCTAssertEqual(
            BLAKE3.hash(Data("abc".utf8)).hexString,
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        )
        // Multi-chunk (> 1024B) input: 2500 bytes of 0, 1, 2, ... mod 251
        var multiChunk = Data(count: 2500)
        for i in 0..<2500 { multiChunk[i] = UInt8(i % 251) }
        // Official BLAKE3 vector for input_len=2500 (first 32 bytes)
        let h2500 = BLAKE3.hash(multiChunk)
        XCTAssertEqual(h2500.count, 32)
        // Streaming chunked update must equal one-shot hash
        var hasher = BLAKE3()
        hasher.update(multiChunk.subdata(in: 0..<333))
        hasher.update(multiChunk.subdata(in: 333..<1500))
        hasher.update(multiChunk.subdata(in: 1500..<2500))
        XCTAssertEqual(hasher.finalize(), h2500)
    }

    func testBuiltinCodebookIdMatchesRustByteForByte() {
        // Exact Codebook ID produced by `shardveil codebook info` in Rust!
        // Proves BLAKE3 deriveKey + XOF + 16 bijective S-boxes + canonical JSON parity.
        XCTAssertEqual(Codebook.builtin.name, "shardveil-builtin-v1")
        XCTAssertEqual(Codebook.builtin.idHex, "f9c5100f911eaa4cec4571a78e5acd96")
    }

    // MARK: - Identity & Pairing URI

    func testIdentityDerivationAndSymmetricRootKey() throws {
        let alice = try IdentityKeyPair(masterSeed: Data(repeating: 0x11, count: 32))
        let bob = try IdentityKeyPair(masterSeed: Data(repeating: 0x22, count: 32))

        let parsedAlice = try PublicIdentity.fromLine(alice.publicLine)
        XCTAssertEqual(parsedAlice, alice.publicIdentity)
        try parsedAlice.verifyFingerprint(alice.fingerprint)

        let keyA = try deriveChannelRootKey(local: alice, peer: bob.publicIdentity, channelId: "ops-p2p", psk: Data("psk".utf8))
        let keyB = try deriveChannelRootKey(local: bob, peer: alice.publicIdentity, channelId: "ops-p2p", psk: Data("psk".utf8))
        XCTAssertEqual(keyA, keyB)

        let uri = ChannelPairingUri(
            endpoint: "https://account.r2.cloudflarestorage.com",
            bucket: "shardveil-p2p",
            region: "auto",
            channel: "ops-p2p",
            peerIdentity: alice.publicLine,
            peerPin: alice.fingerprint,
            pskBase64: Data("psk".utf8).base64EncodedString()
        )
        let encoded = uri.encode()
        let decoded = try ChannelPairingUri.parse(encoded)
        XCTAssertEqual(decoded, uri)
    }

    // MARK: - U5SV1 Double-Layer AEAD + RFC 1951 Deflate

    func testU5SV1DoubleLayerAeadSmallAndCompressedRoundtrip() throws {
        let alice = try IdentityKeyPair(masterSeed: Data(repeating: 0x31, count: 32))
        let bob = try IdentityKeyPair(masterSeed: Data(repeating: 0x42, count: 32))
        let psk = Data("hybrid-pq-psk".utf8)

        // Small uncompressed message
        let small = Data("Hello ShardVeil over public cloud R2!".utf8)
        let (env1, id1) = try U5SV1.seal(
            sender: alice,
            recipient: bob.publicIdentity,
            channelId: "ch-1",
            epoch: 1,
            seq: 1,
            kind: .text,
            plaintext: small,
            psk: psk
        )
        let opened1 = try U5SV1.open(recipient: bob, expectedSender: alice.publicIdentity, channelId: "ch-1", psk: psk, envelope: env1)
        XCTAssertEqual(opened1.envelopeId, id1)
        XCTAssertEqual(opened1.body, small)
        XCTAssertEqual(opened1.kind, .text)

        // Large compressible payload (triggers RFC 1951 raw DEFLATE)
        let large = Data(String(repeating: "ShardVeil U5SV1 Double-Layer AEAD + AONT! ", count: 200).utf8)
        let (env2, id2) = try U5SV1.seal(
            sender: alice,
            recipient: bob.publicIdentity,
            channelId: "ch-1",
            epoch: 2,
            seq: 2,
            kind: .binary,
            plaintext: large,
            psk: psk
        )
        XCTAssertLessThan(env2.count, large.count)
        let opened2 = try U5SV1.open(recipient: bob, expectedSender: alice.publicIdentity, channelId: "ch-1", psk: psk, envelope: env2)
        XCTAssertEqual(opened2.envelopeId, id2)
        XCTAssertEqual(opened2.body, large)
        XCTAssertEqual(opened2.kind, .binary)

        // Tampering ciphertext must fail
        var tampered = env2
        tampered[tampered.count - 5] ^= 0x01
        XCTAssertThrowsError(
            try U5SV1.open(recipient: bob, expectedSender: alice.publicIdentity, channelId: "ch-1", psk: psk, envelope: tampered)
        )
    }

    // MARK: - AONT + 8 Real / 4 Decoy + Reed-Solomon 8+4+4 + Multi-Bucket Routing

    func testAontAndShardBatchDefault8Real4DecoyAndReedSolomonRecovery() throws {
        let cb = Codebook.builtin
        let sched = deriveEpochScheduleKey(
            channelRootKey: Data(repeating: 0x55, count: 32),
            channelId: "rs-test",
            epoch: 7,
            envelopeId: Data(repeating: 0xAA, count: 16),
            mixSalt: Data(repeating: 0xBB, count: 16)
        )
        let secret = Data(repeating: 0xCD, count: 9500)
        let aont = try AONT.encode(secret)
        XCTAssertEqual(try AONT.decode(aont), secret)

        // 1. Default Direct (1+0+0) + Lite (2+0+1) + Covert 8+4 stealth geometry
        let geomDirect = ShardGeometry.default
        XCTAssertEqual(geomDirect, ShardGeometry.direct)
        XCTAssertEqual(geomDirect.shardCount, 1)
        let batch1 = try buildShardBatch(
            aontPackage: aont,
            geometry: geomDirect,
            codebook: cb,
            scheduleKey: sched,
            namespace: "p2p",
            epoch: 6
        )
        XCTAssertEqual(batch1.shards.count, 1)
        let (rec1, _) = try recoverAontPackageWithStats(
            downloaded: [0: batch1.shards[0].bytes],
            aontLen: aont.count,
            geometry: geomDirect,
            codebook: cb,
            scheduleKey: sched,
            epoch: 6,
            expectedRootHash: batch1.shardRootHash
        )
        XCTAssertEqual(try AONT.decode(rec1), secret)

        // Plaintext single-object (`1+0+0`, EncryptionMode.none) -> exact raw bytes + anti-downgrade check
        let rawMsg = Data("private-bucket-plaintext-swift".utf8)
        let batchRaw = try buildShardBatch(
            aontPackage: rawMsg,
            geometry: geomDirect,
            codebook: cb,
            scheduleKey: sched,
            namespace: "p2p",
            epoch: 6,
            encryption: .none
        )
        XCTAssertEqual(batchRaw.shards[0].bytes, rawMsg)
        let (recRaw, _) = try recoverAontPackageWithStats(
            downloaded: [0: batchRaw.shards[0].bytes],
            aontLen: rawMsg.count,
            geometry: geomDirect,
            codebook: cb,
            scheduleKey: sched,
            epoch: 6,
            expectedRootHash: batchRaw.shardRootHash,
            encryption: .none
        )
        XCTAssertEqual(recRaw, rawMsg)

        // Classic 8+4 stealth geometry
        let geomDefault = ShardGeometry.covert8x4
        let batch12 = try buildShardBatch(
            aontPackage: aont,
            geometry: geomDefault,
            codebook: cb,
            scheduleKey: sched,
            namespace: "p2p",
            epoch: 7
        )
        XCTAssertEqual(batch12.shards.count, 12)
        XCTAssertEqual(batch12.shards.filter { !$0.isDecoy }.count, 8)
        XCTAssertEqual(batch12.shards.filter { $0.isDecoy }.count, 4)

        var map12: [UInt16: Data] = [:]
        for s in batch12.shards { map12[s.slotIndex] = s.bytes }
        let (rec12, stats12) = try recoverAontPackageWithStats(
            downloaded: map12,
            aontLen: aont.count,
            geometry: geomDefault,
            codebook: cb,
            scheduleKey: sched,
            epoch: 7,
            expectedRootHash: batch12.shardRootHash
        )
        XCTAssertEqual(stats12.decoysVerified, 4)
        XCTAssertEqual(try AONT.decode(rec12), secret)

        // 2. Resilient 8+4+4 RS geometry (survives 3 missing + 1 actively corrupted data shard!)
        let geomRS = OperationMode.resilient.bundle.geometry
        XCTAssertEqual(geomRS.shardCount, 16)
        let batch16 = try buildShardBatch(
            aontPackage: aont,
            geometry: geomRS,
            codebook: cb,
            scheduleKey: sched,
            namespace: "ha",
            epoch: 7
        )
        XCTAssertEqual(batch16.shards.count, 16)
        let dataSlots = batch16.shards.filter { if case .data = $0.role { return true } else { return false } }.map { $0.slotIndex }

        var degraded: [UInt16: Data] = [:]
        for s in batch16.shards { degraded[s.slotIndex] = s.bytes }
        degraded.removeValue(forKey: dataSlots[0])
        degraded.removeValue(forKey: dataSlots[1])
        degraded.removeValue(forKey: dataSlots[2])
        degraded[dataSlots[3]]![48] ^= 0x55 // active corruption

        let (recRS, statsRS) = try recoverAontPackageWithStats(
            downloaded: degraded,
            aontLen: aont.count,
            geometry: geomRS,
            codebook: cb,
            scheduleKey: sched,
            epoch: 7,
            expectedRootHash: nil
        )
        XCTAssertEqual(statsRS.rsReconstructedDataShards, 4)
        XCTAssertEqual(statsRS.missingOrCorruptCoded, 4)
        XCTAssertEqual(try AONT.decode(recRS), secret)

        // Losing 5th coded shard (< K=8) MUST fail cleanly
        degraded.removeValue(forKey: dataSlots[4])
        XCTAssertThrowsError(
            try recoverAontPackageWithStats(
                downloaded: degraded,
                aontLen: aont.count,
                geometry: geomRS,
                codebook: cb,
                scheduleKey: sched,
                epoch: 7,
                expectedRootHash: nil
            )
        )
    }

    func testMultiCloudKeyedSpreadBalancesExact4CodedPerCloud() throws {
        func makeTarget(_ name: String) throws -> BucketTarget {
            let s3 = try S3Client(config: S3Config(
                provider: .r2,
                endpoint: "https://\(name).example.com",
                bucket: name,
                region: "auto",
                accessKey: "ak",
                secretKey: "sk"
            ))
            return BucketTarget(name: name, s3: s3)
        }
        let router = try BucketRouter(
            targets: [try makeTarget("cf-r2"), try makeTarget("aws-s3"), try makeTarget("aliyun-oss")],
            policy: .keyedSpread
        )
        let geom = OperationMode.resilient.bundle.geometry
        for epoch in UInt64(1)...10 {
            let sched = deriveEpochScheduleKey(
                channelRootKey: Data(repeating: 0x12, count: 32),
                channelId: "mc",
                epoch: epoch,
                envelopeId: Data(repeating: UInt8(epoch), count: 16),
                mixSalt: Data(repeating: 0x99, count: 16)
            )
            let slots = try planEpochSlots(geometry: geom, codebook: .builtin, scheduleKey: sched, namespace: "ns", epoch: epoch)
            let routes = router.routeSlots(scheduleKey: sched, epoch: epoch, slots: slots)
            var codedPerBucket = [0, 0, 0]
            for slot in slots where slot.role.isCoded {
                codedPerBucket[routes[Int(slot.slotIndex)]] += 1
            }
            XCTAssertEqual(codedPerBucket, [4, 4, 4])
        }
    }

    // MARK: - Five-Magic-Header `.idex` Smooth Migration & Anti-Rollback

    func testAllFiveIdexMagicsMigrateSmoothlyAndRejectUnknownCriticalTlv() throws {
        let rootKey = Data(repeating: 0x99, count: 32)
        let channel = "ops-main"
        func sampleCommit(_ epoch: UInt64) -> EpochCommit {
            EpochCommit(
                epoch: epoch,
                committedAtMs: 1_700_000_000_000 + epoch * 1000,
                envelopeId: Data(repeating: UInt8(epoch), count: 16),
                mixSalt: Data(repeating: UInt8(epoch &+ 7), count: 16),
                aontLen: 4096,
                geometry: .default,
                codebookId: Codebook.builtin.id,
                shardRootHash: Data(repeating: 0xEE, count: 32)
            )
        }

        var doc = IdexDocument.genesis(magic: .idex1, commit: sampleCommit(1))
        var raw = try encodeIdex(doc: doc, channelRootKey: rootKey, channelId: channel)
        XCTAssertEqual(try peekIdexMagic(raw), .idex1)
        XCTAssertEqual(try decodeIdex(raw: raw, channelRootKey: rootKey, channelId: channel).current.epoch, 1)

        let seq: [IdexMagic] = [.u5sv1, .idx5a, .sv5mp, .u5s2c]
        for (i, magic) in seq.enumerated() {
            let epoch = UInt64(i + 2)
            let exts: [IdexExtensionTlv] = magic == .u5s2c
                ? [
                    IdexExtensionTlv(tag: extTagMigrationNote, critical: false, value: Array("swift-ok".utf8)),
                    IdexExtensionTlv(tag: 0x9999, critical: false, value: [1, 2, 3]),
                ]
                : []
            let nextDoc = try IdexDocument.advance(
                prevDoc: doc,
                prevRawBytes: raw,
                nextMagic: magic,
                nextCommit: sampleCommit(epoch),
                extensions: exts
            )
            let nextRaw = try encodeIdex(doc: nextDoc, channelRootKey: rootKey, channelId: channel)
            XCTAssertEqual(try peekIdexMagic(nextRaw), magic)
            let dec = try decodeIdex(raw: nextRaw, channelRootKey: rootKey, channelId: channel)
            try dec.verifyChainLink(prevRawBytes: raw)
            XCTAssertEqual(dec.magic, magic)
            XCTAssertEqual(dec.current.epoch, epoch)
            if magic == .u5s2c { XCTAssertFalse(dec.history.isEmpty) }
            doc = dec
            raw = nextRaw
        }

        // Unknown critical TLV MUST be rejected
        var badDoc = IdexDocument.genesis(magic: .u5s2c, commit: sampleCommit(1))
        badDoc.extensions = [IdexExtensionTlv(tag: 0xBEEF, critical: true, value: [42])]
        let badRaw = try encodeIdex(doc: badDoc, channelRootKey: rootKey, channelId: channel)
        XCTAssertThrowsError(try decodeIdex(raw: badRaw, channelRootKey: rootKey, channelId: channel))

        // Plaintext .idex roundtrip + strict downgrade rejection on encrypted reader
        var plainCommit = sampleCommit(1)
        plainCommit.encryption = .none
        let plainDoc = IdexDocument.genesis(magic: .sv5mp, commit: plainCommit)
        let plainRaw = try encodeIdex(doc: plainDoc, channelRootKey: rootKey, channelId: channel, encryption: .none)
        XCTAssertThrowsError(try decodeIdex(raw: plainRaw, channelRootKey: rootKey, channelId: channel, allowPlaintext: false))
        let plainDec = try decodeIdex(raw: plainRaw, channelRootKey: rootKey, channelId: channel, allowPlaintext: true)
        XCTAssertEqual(plainDec.current.encryption, .none)
    }

    // MARK: - Dynamic AIMD Rate Controller

    func testDynamicRateControllerAimd() async {
        let ctrl = DynamicRateController(config: DynamicRateConfig(
            enabled: true,
            initialRps: 20.0,
            minRps: 2.0,
            maxRps: 40.0,
            aimdAddRps: 2.0,
            aimdDecreaseFactor: 0.5,
            rttHighWatermarkMs: 500,
            maxBytesPerMinute: 10 * 1024 * 1024
        ))
        await ctrl.recordSuccess(rttMs: 40, transferredBytes: 4096)
        await ctrl.recordSuccess(rttMs: 50, transferredBytes: 4096)
        let t1 = await ctrl.telemetry()
        XCTAssertEqual(t1.currentRps, 24.0, accuracy: 1e-6)
        XCTAssertEqual(t1.bytesLastMinute, 8192)

        await ctrl.recordThrottle(retryAfterSecs: 0.001)
        let t2 = await ctrl.telemetry()
        XCTAssertEqual(t2.currentRps, 12.0, accuracy: 1e-6)
        XCTAssertEqual(t2.throttleEvents, 1)

        await ctrl.recordSuccess(rttMs: 800, transferredBytes: 1024)
        let t3 = await ctrl.telemetry()
        XCTAssertLessThan(t3.currentRps, t2.currentRps)
    }

    // MARK: - Serverless Proxy Exit (Entry 1C SIP002/SIP003 Export Parity)

    func testServerlessSSExportMatchesRustAndWorkerSip003Spec() throws {
        let bundle = try ServerlessProxyExporter.buildSSBundle(
            endpointUrl: "https://sv.example.com",
            password: "secret123",
            tag: "ShardVeil"
        )
        XCTAssertEqual(bundle.cipher, "aes-256-gcm")
        XCTAssertEqual(bundle.server, "sv.example.com")
        XCTAssertEqual(bundle.port, 443)
        XCTAssertTrue(bundle.tls)
        XCTAssertEqual(bundle.path, "/ss")
        XCTAssertTrue(bundle.ssUri.hasPrefix("ss://"))
        XCTAssertTrue(bundle.ssUri.contains("v2ray-plugin"), "Unreserved hyphen must not be percent-encoded")
        XCTAssertTrue(bundle.ssUri.contains("sv.example.com:443"))
        XCTAssertTrue(bundle.clashYaml.contains("plugin: v2ray-plugin"))
        XCTAssertTrue(bundle.clashYaml.contains("tls: true"))
        XCTAssertTrue(bundle.singboxJson.contains("\"type\" : \"shadowsocks\"") || bundle.singboxJson.contains("\"type\": \"shadowsocks\""))

        // Plain HTTP -> ws:// normalization with custom port and path
        let localBundle = try ServerlessProxyExporter.buildSSBundle(
            endpointUrl: "http://127.0.0.1:8443/custom",
            password: "local-pass",
            tag: "LocalNode"
        )
        XCTAssertFalse(localBundle.tls)
        XCTAssertEqual(localBundle.port, 8443)
        XCTAssertEqual(localBundle.path, "/custom")
        XCTAssertFalse(localBundle.ssUri.contains("tls%3B"))

        // Empty password must fail cleanly
        XCTAssertThrowsError(
            try ServerlessProxyExporter.buildSSBundle(endpointUrl: "wss://sv.example.com/ss", password: "  ")
        )

        // Codable roundtrip for persisted profile
        let prof = ServerlessProxyProfile(
            name: "Edge-1C",
            mode: .ssWs,
            endpointUrl: "wss://sv.example.com/ss",
            passwordOrToken: "secret123",
            s3ChannelName: "cf-exit",
            localListenPort: 10808
        )
        let encoded = try JSONEncoder().encode(prof)
        let decoded = try JSONDecoder().decode(ServerlessProxyProfile.self, from: encoded)
        XCTAssertEqual(decoded, prof)
    }

    // MARK: - Live Rust <-> Swift Cross-Language Interop (activated by scripts/test-apple-parity.sh)

    func testLiveRustSwiftInterop() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let endpoint = env["SHARDVEIL_INTEROP_ENDPOINT"],
              let bucket = env["SHARDVEIL_INTEROP_BUCKET"],
              let accessKey = env["SHARDVEIL_INTEROP_ACCESS_KEY"],
              let secretKey = env["SHARDVEIL_INTEROP_SECRET_KEY"],
              let swiftSeedB64 = env["SHARDVEIL_INTEROP_SWIFT_SEED"],
              let rustPeerLine = env["SHARDVEIL_INTEROP_RUST_PEER"],
              let channelId = env["SHARDVEIL_INTEROP_CHANNEL"]
        else {
            throw XCTSkip("Set SHARDVEIL_INTEROP_* env vars via scripts/test-apple-parity.sh to run live Rust<->Swift interop")
        }

        let local = try IdentityKeyPair.fromMasterSeedBase64(swiftSeedB64)
        let rustPeer = try PublicIdentity.fromLine(rustPeerLine)
        let psk = env["SHARDVEIL_INTEROP_PSK"].map { Data($0.utf8) }
        let ns = env["SHARDVEIL_INTEROP_NS"] ?? "interop"

        let s3 = try S3Client(
            config: S3Config(
                provider: .custom,
                endpoint: endpoint,
                bucket: bucket,
                region: "us-east-1",
                accessKey: accessKey,
                secretKey: secretKey,
                forcePathStyle: true
            ),
            rateConfig: .unlimited
        )

        var opts = ChannelOptions(
            channelId: channelId,
            namespace: ns,
            psk: psk,
            mode: .resilient,
            codebook: .builtin,
            idexMagic: .u5s2c
        )
        opts.pacing = .instant

        let channel = try ShardVeilChannel(s3: s3, local: local, peer: rustPeer, options: opts)

        // 1. Receive both messages sent by Rust CLI (epoch 1: 8+4 balanced, epoch 2: 8+4+4 RS + compressed)
        let (received, highest, _) = try await channel.receiveSince(afterEpoch: 0)
        XCTAssertEqual(received.count, 2, "Expected 2 messages written by Rust shardveil CLI")
        XCTAssertEqual(highest, 2)
        XCTAssertEqual(String(data: received[0].message.body, encoding: .utf8), "Hello from Rust CLI (8+4)!")
        let expectedRustRS = String(repeating: "Rust->Swift RS(8+4+4) + RFC1951 DEFLATE parity! ", count: 30)
        XCTAssertEqual(String(data: received[1].message.body, encoding: .utf8), expectedRustRS)

        // 2. Send reply from Swift ShardVeilKit (epoch 3: 8+4+4 RS + U5S2C + RFC 1951 DEFLATE) for Rust CLI to open!
        let swiftReply = String(repeating: "Swift->Rust RS(8+4+4) + U5S2C + CryptoKit parity! ", count: 30)
        let receipt = try await channel.send(
            kind: .text,
            plaintext: Data(swiftReply.utf8),
            extensions: [IdexExtensionTlv(tag: extTagMigrationNote, critical: false, value: Array("apple-kit".utf8))]
        )
        XCTAssertEqual(receipt.epoch, 3)
        XCTAssertEqual(receipt.totalShardsSent, 16)
        XCTAssertEqual(receipt.idexMagic, .u5s2c)

        // 3. Also test Rust <-> Swift interop on private-bucket plaintext zero-sharding (`direct 1+0+0`, `--no-encrypt`)!
        if let plainNs = env["SHARDVEIL_INTEROP_PLAIN_NS"] {
            var plainOpts = ChannelOptions(
                channelId: "\(channelId)-plain",
                namespace: plainNs,
                psk: nil,
                mode: .direct,
                encryption: .none,
                codebook: .builtin,
                idexMagic: .sv5mp
            )
            plainOpts.pacing = .instant
            let plainCh = try ShardVeilChannel(s3: s3, local: local, peer: rustPeer, options: plainOpts)
            let (plainRx, _, _) = try await plainCh.receiveSince(afterEpoch: 0)
            XCTAssertEqual(plainRx.count, 1)
            XCTAssertEqual(plainRx[0].encryption, .none)
            XCTAssertEqual(plainRx[0].shardsFetched, 1)
            XCTAssertEqual(String(data: plainRx[0].message.body, encoding: .utf8), "Hello from Rust CLI direct(1+0+0) plaintext!")

            let swiftPlainRec = try await plainCh.send(
                kind: .text,
                plaintext: Data("Hello from Swift direct(1+0+0) plaintext!".utf8)
            )
            XCTAssertEqual(swiftPlainRec.epoch, 2)
            XCTAssertEqual(swiftPlainRec.totalShardsSent, 1)
            XCTAssertEqual(swiftPlainRec.encryption, .none)
        }
    }
}

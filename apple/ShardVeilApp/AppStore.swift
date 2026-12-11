import Foundation
import ShardVeilKit
import SwiftUI

public struct SavedBucketProfile: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: UUID = UUID()
    public var name: String
    public var provider: CloudProvider
    public var endpoint: String
    public var bucket: String
    public var region: String
    public var accessKey: String
    public var secretKey: String
    public var forcePathStyle: Bool
    public var weight: Int
    public var mirrorIdex: Bool

    public init(
        id: UUID = UUID(),
        name: String = "",
        provider: CloudProvider = .r2,
        endpoint: String = "",
        bucket: String = "",
        region: String? = nil,
        accessKey: String = "",
        secretKey: String = "",
        forcePathStyle: Bool? = nil,
        weight: Int = 1,
        mirrorIdex: Bool = true
    ) {
        self.id = id
        self.name = name.isEmpty ? bucket : name
        self.provider = provider
        self.region = region ?? provider.defaultRegion
        self.endpoint = endpoint.isEmpty ? (provider.defaultEndpoint(region: self.region) ?? "") : endpoint
        self.bucket = bucket
        self.accessKey = accessKey
        self.secretKey = secretKey
        self.forcePathStyle = forcePathStyle ?? provider.defaultForcePathStyle
        self.weight = max(1, weight)
        self.mirrorIdex = mirrorIdex
    }

    public func toS3Config() -> S3Config {
        S3Config(
            provider: provider,
            endpoint: endpoint.trimmingCharacters(in: .whitespacesAndNewlines),
            bucket: bucket.trimmingCharacters(in: .whitespacesAndNewlines),
            region: region.trimmingCharacters(in: .whitespacesAndNewlines),
            accessKey: accessKey.trimmingCharacters(in: .whitespacesAndNewlines),
            secretKey: secretKey.trimmingCharacters(in: .whitespacesAndNewlines),
            forcePathStyle: forcePathStyle
        )
    }
}

public struct SavedChannel: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: UUID = UUID()
    public var displayName: String
    public var channelId: String
    public var namespace: String
    public var mode: OperationMode
    public var encryption: EncryptionMode = .u5sv1
    public var customRealShards: UInt16? = nil
    public var customRsParityShards: UInt16? = nil
    public var customDecoyShards: UInt16? = nil
    public var routingPolicy: RoutingPolicy
    public var preferredMagic: IdexMagic?
    public var maxBytesPerMinuteMB: Int
    public var primaryBucket: SavedBucketProfile
    public var extraBuckets: [SavedBucketProfile]
    public var peerPublicLine: String
    public var peerPin: String
    public var psk: String
    public var lastEpoch: UInt64
    public var lastEtag: String?

    public init(
        id: UUID = UUID(),
        displayName: String,
        channelId: String,
        namespace: String,
        mode: OperationMode,
        encryption: EncryptionMode = .u5sv1,
        customRealShards: UInt16? = nil,
        customRsParityShards: UInt16? = nil,
        customDecoyShards: UInt16? = nil,
        routingPolicy: RoutingPolicy,
        preferredMagic: IdexMagic?,
        maxBytesPerMinuteMB: Int,
        primaryBucket: SavedBucketProfile,
        extraBuckets: [SavedBucketProfile],
        peerPublicLine: String,
        peerPin: String,
        psk: String,
        lastEpoch: UInt64,
        lastEtag: String?
    ) {
        self.id = id
        self.displayName = displayName
        self.channelId = channelId
        self.namespace = namespace
        self.mode = mode
        self.encryption = encryption
        self.customRealShards = customRealShards
        self.customRsParityShards = customRsParityShards
        self.customDecoyShards = customDecoyShards
        self.routingPolicy = routingPolicy
        self.preferredMagic = preferredMagic
        self.maxBytesPerMinuteMB = maxBytesPerMinuteMB
        self.primaryBucket = primaryBucket
        self.extraBuckets = extraBuckets
        self.peerPublicLine = peerPublicLine
        self.peerPin = peerPin
        self.psk = psk
        self.lastEpoch = lastEpoch
        self.lastEtag = lastEtag
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.displayName = try c.decode(String.self, forKey: .displayName)
        self.channelId = try c.decode(String.self, forKey: .channelId)
        self.namespace = try c.decode(String.self, forKey: .namespace)
        self.mode = try c.decode(OperationMode.self, forKey: .mode)
        self.encryption = try c.decodeIfPresent(EncryptionMode.self, forKey: .encryption) ?? .u5sv1
        self.customRealShards = try c.decodeIfPresent(UInt16.self, forKey: .customRealShards)
        self.customRsParityShards = try c.decodeIfPresent(UInt16.self, forKey: .customRsParityShards)
        self.customDecoyShards = try c.decodeIfPresent(UInt16.self, forKey: .customDecoyShards)
        self.routingPolicy = try c.decode(RoutingPolicy.self, forKey: .routingPolicy)
        self.preferredMagic = try c.decodeIfPresent(IdexMagic.self, forKey: .preferredMagic)
        self.maxBytesPerMinuteMB = try c.decode(Int.self, forKey: .maxBytesPerMinuteMB)
        self.primaryBucket = try c.decode(SavedBucketProfile.self, forKey: .primaryBucket)
        self.extraBuckets = try c.decode([SavedBucketProfile].self, forKey: .extraBuckets)
        self.peerPublicLine = try c.decode(String.self, forKey: .peerPublicLine)
        self.peerPin = try c.decode(String.self, forKey: .peerPin)
        self.psk = try c.decode(String.self, forKey: .psk)
        self.lastEpoch = try c.decode(UInt64.self, forKey: .lastEpoch)
        self.lastEtag = try c.decodeIfPresent(String.self, forKey: .lastEtag)
    }

    public var totalBucketCount: Int { 1 + extraBuckets.count }

    public var cloudBadges: [String] {
        var list = [primaryBucket.provider.rawValue.uppercased()]
        for b in extraBuckets {
            let tag = b.provider.rawValue.uppercased()
            if !list.contains(tag) { list.append(tag) }
        }
        return list
    }
}

public struct ChatMessage: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID = UUID()
    public var epoch: UInt64
    public var isOutgoing: Bool
    public var kind: MessageKind
    public var text: String
    public var fileName: String?
    public var fileDataBase64: String?
    public var timestamp: Date
    public var magic: IdexMagic
    public var shardsCount: Int
    public var decoysVerified: Int
    public var rsReconstructed: Int
    public var elapsedMs: Int?
}

public enum SidebarDestination: Hashable, Sendable {
    case proxyExit
    case channel(UUID)
}

@MainActor
final class AppStore: ObservableObject {
    @Published var identity: IdentityKeyPair
    @Published var channels: [SavedChannel] = []
    @Published var selectedDestination: SidebarDestination? = .proxyExit
    @Published var proxyProfile: ServerlessProxyProfile = .default
    @Published var messagesByChannel: [UUID: [ChatMessage]] = [:]
    @Published var telemetryByChannel: [UUID: RateTelemetry] = [:]
    @Published var busyChannelIds: Set<UUID> = []
    @Published var watchingChannelIds: Set<UUID> = []
    @Published var lastErrorMessage: String?
    @Published var pendingPairingUri: ChannelPairingUri?

    private var watchTasks: [UUID: Task<Void, Never>] = [:]
    private var liveClients: [UUID: ShardVeilChannel] = [:]

    private let channelsURL: URL
    private let messagesURL: URL
    private let proxyProfileURL: URL

    init() {
        self.identity = IdentityStore.loadOrCreate()
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("ShardVeil", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        self.channelsURL = base.appendingPathComponent("channels.json")
        self.messagesURL = base.appendingPathComponent("messages.json")
        self.proxyProfileURL = base.appendingPathComponent("proxy_profile.json")
        loadPersisted()
    }

    var selectedChannel: SavedChannel? {
        guard case .channel(let id) = selectedDestination else { return nil }
        return channels.first { $0.id == id }
    }

    func updateProxyProfile(_ profile: ServerlessProxyProfile) {
        proxyProfile = profile
        if let data = try? JSONEncoder().encode(profile) {
            try? data.write(to: proxyProfileURL, options: .atomic)
            // Mirror to optional App Group for NEPacketTunnelProvider when signed with a Team ID
            if let sharedDefaults = UserDefaults(suiteName: "group.io.github.m9rco.shardveil") {
                sharedDefaults.set(data, forKey: "serverless_proxy_profile")
            }
        }
    }

    func updateIdentity(_ newIdentity: IdentityKeyPair) {
        identity = newIdentity
        IdentityStore.save(newIdentity)
        liveClients.removeAll()
    }

    func addChannel(_ channel: SavedChannel) {
        channels.append(channel)
        selectedDestination = .channel(channel.id)
        persist()
    }

    func updateChannel(_ channel: SavedChannel) {
        guard let idx = channels.firstIndex(where: { $0.id == channel.id }) else { return }
        channels[idx] = channel
        liveClients.removeValue(forKey: channel.id)
        persist()
    }

    func deleteChannel(_ id: UUID) {
        stopWatching(channelId: id)
        channels.removeAll { $0.id == id }
        messagesByChannel.removeValue(forKey: id)
        liveClients.removeValue(forKey: id)
        if selectedDestination == .channel(id) {
            selectedDestination = channels.first.map { .channel($0.id) } ?? .proxyExit
        }
        persist()
    }

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == "shardveil" else { return }
        do {
            pendingPairingUri = try ChannelPairingUri.parse(url.absoluteString)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func buildChannelHandle(for saved: SavedChannel) throws -> ShardVeilChannel {
        if let cached = liveClients[saved.id] {
            return cached
        }
        let peer = try PublicIdentity.fromLine(saved.peerPublicLine)
        if !saved.peerPin.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            try peer.verifyFingerprint(saved.peerPin.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        let bundle = saved.mode.bundle
        var rateCfg = bundle.rate
        if saved.maxBytesPerMinuteMB > 0 {
            rateCfg.maxBytesPerMinute = UInt64(saved.maxBytesPerMinuteMB) * 1024 * 1024
        }

        let primaryClient = try S3Client(config: saved.primaryBucket.toS3Config(), rateConfig: rateCfg)
        var targets = [
            BucketTarget(
                name: saved.primaryBucket.name.isEmpty ? saved.primaryBucket.bucket : saved.primaryBucket.name,
                s3: primaryClient,
                weight: saved.primaryBucket.weight,
                mirrorIdex: true
            )
        ]
        for extra in saved.extraBuckets {
            let extraClient = try S3Client(config: extra.toS3Config(), rateConfig: rateCfg)
            targets.append(
                BucketTarget(
                    name: extra.name.isEmpty ? extra.bucket : extra.name,
                    s3: extraClient,
                    weight: extra.weight,
                    mirrorIdex: extra.mirrorIdex
                )
            )
        }

        let router = try BucketRouter(targets: targets, policy: saved.routingPolicy)
        let pskData = saved.psk.isEmpty ? nil : Data(saved.psk.utf8)
        var opts = ChannelOptions(
            channelId: saved.channelId,
            namespace: saved.namespace,
            psk: pskData,
            mode: saved.mode,
            encryption: saved.encryption,
            codebook: .builtin,
            idexMagic: saved.preferredMagic
        )
        if let real = saved.customRealShards { opts.geometry.real_shards = real }
        if let rs = saved.customRsParityShards { opts.geometry.rs_parity_shards = rs }
        if let decoy = saved.customDecoyShards { opts.geometry.decoy_shards = decoy }
        let handle = try ShardVeilChannel(router: router, local: identity, peer: peer, options: opts)
        liveClients[saved.id] = handle
        return handle
    }

    func sendMessage(channelId: UUID, text: String, overrideMagic: IdexMagic? = nil) async {
        guard var saved = channels.first(where: { $0.id == channelId }) else { return }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        busyChannelIds.insert(channelId)
        defer { busyChannelIds.remove(channelId) }

        do {
            if let overrideMagic, saved.preferredMagic != overrideMagic {
                saved.preferredMagic = overrideMagic
                updateChannel(saved)
            }
            let ch = try buildChannelHandle(for: saved)
            let receipt = try await ch.send(kind: .text, plaintext: Data(trimmed.utf8))
            telemetryByChannel[channelId] = await ch.router.primary.rateController.telemetry()

            let msg = ChatMessage(
                epoch: receipt.epoch,
                isOutgoing: true,
                kind: .text,
                text: trimmed,
                fileName: nil,
                fileDataBase64: nil,
                timestamp: Date(),
                magic: receipt.idexMagic,
                shardsCount: receipt.totalShardsSent,
                decoysVerified: Int(receipt.decoyShards),
                rsReconstructed: 0,
                elapsedMs: receipt.elapsedMs
            )
            messagesByChannel[channelId, default: []].append(msg)
            saved.lastEpoch = max(saved.lastEpoch, receipt.epoch)
            saved.lastEtag = receipt.idexEtag
            updateChannel(saved)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func sendFile(channelId: UUID, fileURL: URL) async {
        guard var saved = channels.first(where: { $0.id == channelId }) else { return }
        busyChannelIds.insert(channelId)
        defer { busyChannelIds.remove(channelId) }

        let scoped = fileURL.startAccessingSecurityScopedResource()
        defer { if scoped { fileURL.stopAccessingSecurityScopedResource() } }

        do {
            let fileData = try Data(contentsOf: fileURL)
            let fileName = fileURL.lastPathComponent
            // Wire format matching Rust CLI `--file`: u16BE(nameLen) || nameUTF8 || fileBytes
            let nameBytes = Data(fileName.utf8)
            var framed = Data(capacity: 2 + nameBytes.count + fileData.count)
            var lenBE = UInt16(nameBytes.count).bigEndian
            withUnsafeBytes(of: &lenBE) { framed.append(contentsOf: $0) }
            framed.append(nameBytes)
            framed.append(fileData)

            let ch = try buildChannelHandle(for: saved)
            let receipt = try await ch.send(kind: .file, plaintext: framed)
            telemetryByChannel[channelId] = await ch.router.primary.rateController.telemetry()

            let msg = ChatMessage(
                epoch: receipt.epoch,
                isOutgoing: true,
                kind: .file,
                text: "已发送文件: \(fileName) (\(ByteCountFormatter.string(fromByteCount: Int64(fileData.count), countStyle: .file)))",
                fileName: fileName,
                fileDataBase64: fileData.base64EncodedString(),
                timestamp: Date(),
                magic: receipt.idexMagic,
                shardsCount: receipt.totalShardsSent,
                decoysVerified: Int(receipt.decoyShards),
                rsReconstructed: 0,
                elapsedMs: receipt.elapsedMs
            )
            messagesByChannel[channelId, default: []].append(msg)
            saved.lastEpoch = max(saved.lastEpoch, receipt.epoch)
            saved.lastEtag = receipt.idexEtag
            updateChannel(saved)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func pollChannel(channelId: UUID, fromBeginning: Bool = false) async {
        guard var saved = channels.first(where: { $0.id == channelId }) else { return }
        busyChannelIds.insert(channelId)
        defer { busyChannelIds.remove(channelId) }

        do {
            let ch = try buildChannelHandle(for: saved)
            let cursor = fromBeginning ? 0 : saved.lastEpoch
            let etag = fromBeginning ? nil : saved.lastEtag
            let (envelopes, highest, latestEtag) = try await ch.receiveSince(afterEpoch: cursor, lastEtag: etag)
            telemetryByChannel[channelId] = await ch.router.primary.rateController.telemetry()

            if !envelopes.isEmpty {
                var existing = messagesByChannel[channelId, default: []]
                let existingEpochs = Set(existing.map { $0.epoch })
                for env in envelopes where !existingEpochs.contains(env.epoch) {
                    let parsed = decodeDisplayMessage(env)
                    existing.append(parsed)
                }
                existing.sort { $0.epoch < $1.epoch }
                messagesByChannel[channelId] = existing
            }
            saved.lastEpoch = max(saved.lastEpoch, highest)
            if let latestEtag { saved.lastEtag = latestEtag }
            updateChannel(saved)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func inspectIdex(channelId: UUID) async throws -> IdexInspection? {
        guard let saved = channels.first(where: { $0.id == channelId }) else { return nil }
        let ch = try buildChannelHandle(for: saved)
        let res = try await ch.inspectIdex()
        telemetryByChannel[channelId] = await ch.router.primary.rateController.telemetry()
        return res
    }

    func toggleWatching(channelId: UUID) {
        if watchingChannelIds.contains(channelId) {
            stopWatching(channelId: channelId)
        } else {
            watchingChannelIds.insert(channelId)
            watchTasks[channelId] = Task { [weak self] in
                while !Task.isCancelled {
                    guard let self else { break }
                    await self.pollChannel(channelId: channelId)
                    let intervalMs = self.channels.first(where: { $0.id == channelId })?.mode.bundle.pacing.pollMaxMs ?? 2000
                    try? await Task.sleep(nanoseconds: max(intervalMs, 1000) * 1_000_000)
                }
            }
        }
    }

    func stopWatching(channelId: UUID) {
        watchTasks[channelId]?.cancel()
        watchTasks.removeValue(forKey: channelId)
        watchingChannelIds.remove(channelId)
    }

    func exportPairingUri(for saved: SavedChannel) -> String {
        ChannelPairingUri(
            endpoint: saved.primaryBucket.endpoint,
            bucket: saved.primaryBucket.bucket,
            region: saved.primaryBucket.region,
            channel: saved.channelId,
            peerIdentity: identity.publicLine,
            peerPin: identity.fingerprint,
            pskBase64: saved.psk.isEmpty ? nil : Data(saved.psk.utf8).base64EncodedString()
        ).encode()
    }

    private func decodeDisplayMessage(_ env: ReceivedEnvelope) -> ChatMessage {
        let ts = Date(timeIntervalSince1970: Double(env.message.timestampMs) / 1000.0)
        if env.message.kind == .file, env.message.body.count >= 2 {
            let nameLen = Int(UInt16(env.message.body[0]) << 8 | UInt16(env.message.body[1]))
            if env.message.body.count >= 2 + nameLen {
                let name = String(data: env.message.body.subdata(in: 2..<(2 + nameLen)), encoding: .utf8) ?? "attachment.bin"
                let payload = env.message.body.subdata(in: (2 + nameLen)..<env.message.body.count)
                return ChatMessage(
                    epoch: env.epoch,
                    isOutgoing: false,
                    kind: .file,
                    text: "收到加密文件: \(name) (\(ByteCountFormatter.string(fromByteCount: Int64(payload.count), countStyle: .file)))",
                    fileName: name,
                    fileDataBase64: payload.base64EncodedString(),
                    timestamp: ts,
                    magic: env.magic,
                    shardsCount: env.shardsFetched,
                    decoysVerified: env.decoysVerified,
                    rsReconstructed: env.rsReconstructed,
                    elapsedMs: nil
                )
            }
        }
        let text = String(data: env.message.body, encoding: .utf8) ?? "<binary \(env.message.body.count) B>"
        return ChatMessage(
            epoch: env.epoch,
            isOutgoing: false,
            kind: env.message.kind,
            text: text,
            fileName: nil,
            fileDataBase64: nil,
            timestamp: ts,
            magic: env.magic,
            shardsCount: env.shardsFetched,
            decoysVerified: env.decoysVerified,
            rsReconstructed: env.rsReconstructed,
            elapsedMs: nil
        )
    }

    private func loadPersisted() {
        if let data = try? Data(contentsOf: channelsURL),
           let decoded = try? JSONDecoder().decode([SavedChannel].self, from: data)
        {
            channels = decoded
            if let first = decoded.first {
                selectedDestination = .channel(first.id)
            }
        }
        if let data = try? Data(contentsOf: messagesURL),
           let decoded = try? JSONDecoder().decode([UUID: [ChatMessage]].self, from: data)
        {
            messagesByChannel = decoded
        }
        if let data = try? Data(contentsOf: proxyProfileURL),
           let decoded = try? JSONDecoder().decode(ServerlessProxyProfile.self, from: data)
        {
            proxyProfile = decoded
        }
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(channels) {
            try? data.write(to: channelsURL, options: .atomic)
        }
        if let data = try? JSONEncoder().encode(messagesByChannel) {
            try? data.write(to: messagesURL, options: .atomic)
        }
    }
}

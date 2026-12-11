import ShardVeilKit
import SwiftUI

struct AddChannelSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss

    let initialUri: ChannelPairingUri?
    let onDismissDone: () -> Void

    @State private var displayName = "ops-p2p"
    @State private var channelId = "ops-p2p"
    @State private var namespace = "edge/v2"
    @State private var mode: OperationMode = .direct
    @State private var encryption: EncryptionMode = .u5sv1
    @State private var customShardsEnabled = false
    @State private var realShards: Int = 1
    @State private var rsParityShards: Int = 0
    @State private var decoyShards: Int = 0
    @State private var routingPolicy: RoutingPolicy = .keyedSpread
    @State private var maxBytesPerMinMB = 128

    // Default to Cloudflare R2 (public cloud, zero egress) — self-hosted is strictly optional!
    @State private var provider: CloudProvider = .r2
    @State private var endpoint = ""
    @State private var bucket = ""
    @State private var region = CloudProvider.r2.defaultRegion
    @State private var accessKey = ""
    @State private var secretKey = ""
    @State private var forcePathStyle = CloudProvider.r2.defaultForcePathStyle

    @State private var extraBuckets: [SavedBucketProfile] = []

    @State private var peerPublicLine = ""
    @State private var peerPin = ""
    @State private var psk = ""
    @State private var pairingUriInput = ""
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        TextField("粘贴 shardveil://channel?... 配对链接", text: $pairingUriInput)
                            .font(.caption.monospaced())
                        Button("导入") {
                            applyPairingUriString(pairingUriInput)
                        }
                        .disabled(pairingUriInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                    Button {
                        if let clip = ClipboardHelper.paste() {
                            pairingUriInput = clip
                            applyPairingUriString(clip)
                        }
                    } label: {
                        Label("从剪贴板一键导入 Rust CLI 配对链接", systemImage: "doc.on.clipboard")
                    }
                } header: {
                    Text("快速配对（与 Rust CLI 互通）")
                }

                Section {
                    TextField("显示名称", text: $displayName)
                    TextField("Channel ID（两端须一致）", text: $channelId)
                    TextField("S3 命名空间前缀（如 edge/v2）", text: $namespace)

                    Picker("运行模式（分片与安全 ↔ 性能/成本）", selection: $mode) {
                        ForEach(OperationMode.allCases) { m in
                            Text(m.title).tag(m)
                        }
                    }
                    .onChange(of: mode) { _, newMode in
                        if let bytes = newMode.bundle.rate.maxBytesPerMinute {
                            maxBytesPerMinMB = Int(bytes / (1024 * 1024))
                        }
                        if !customShardsEnabled {
                            realShards = Int(newMode.bundle.geometry.real_shards)
                            rsParityShards = Int(newMode.bundle.geometry.rs_parity_shards)
                            decoyShards = Int(newMode.bundle.geometry.decoy_shards)
                        }
                    }

                    Text(mode.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Toggle("自定义分片数量（覆盖模式默认）", isOn: $customShardsEnabled)
                    if customShardsEnabled {
                        Stepper("真实数据分片: \(realShards)（1 = 无分片）", value: $realShards, in: 1...32)
                        Stepper("RS 冗余分片: \(rsParityShards)", value: $rsParityShards, in: 0...16)
                        Stepper("诱饵分片: \(decoyShards)", value: $decoyShards, in: 0...16)
                    }

                    Picker("应用层加密", selection: $encryption) {
                        ForEach(EncryptionMode.allCases) { e in
                            Text(e.title).tag(e)
                        }
                    }
                    if encryption == .none {
                        Text("仅建议在云端已开启「私有读写 (HTTP 403)」ACL 的私有桶中关闭应用层加密，可消除加解密开销并直接检视对象。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    Stepper("60s 流量防超支上限: \(maxBytesPerMinMB) MiB/min", value: $maxBytesPerMinMB, in: 2...512, step: 4)
                } header: {
                    Text("通道与动态速率策略")
                }

                Section {
                    Picker("云厂商预设", selection: $provider) {
                        ForEach(CloudProvider.allCases) { p in
                            Text(p.displayName).tag(p)
                        }
                    }
                    .onChange(of: provider) { _, newProvider in
                        region = newProvider.defaultRegion
                        forcePathStyle = newProvider.defaultForcePathStyle
                        if let auto = newProvider.defaultEndpoint(region: region) {
                            endpoint = auto
                        }
                    }

                    TextField("Region（如 auto / us-east-1 / cn-hongkong）", text: $region)
                        .onChange(of: region) { _, newRegion in
                            if let auto = provider.defaultEndpoint(region: newRegion) {
                                endpoint = auto
                            }
                        }

                    TextField(provider.endpointPlaceholder, text: $endpoint)
                        .font(.callout.monospaced())
                    TextField("Bucket 名称", text: $bucket)
                        .font(.callout.monospaced())
                    TextField("Access Key", text: $accessKey)
                        .font(.callout.monospaced())
                    SecureField("Secret Key", text: $secretKey)
                        .font(.callout.monospaced())
                    Toggle("Force Path-Style（R2/B2/自定义开启，AWS/OSS/COS关闭）", isOn: $forcePathStyle)
                } header: {
                    Text("主云中继桶（默认公共云，无需自建服务器）")
                }

                Section {
                    if !extraBuckets.isEmpty {
                        Picker("横向分片路由策略", selection: $routingPolicy) {
                            Text("KeyedSpread（均衡抗单云解包，推荐）").tag(RoutingPolicy.keyedSpread)
                            Text("RoundRobin（轮询）").tag(RoutingPolicy.roundRobin)
                            Text("Weighted（按权重）").tag(RoutingPolicy.weighted)
                        }
                    }

                    ForEach($extraBuckets) { $extra in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Picker("云厂商", selection: $extra.provider) {
                                    ForEach(CloudProvider.allCases) { p in
                                        Text(p.rawValue.uppercased()).tag(p)
                                    }
                                }
                                .onChange(of: extra.provider) { _, np in
                                    extra.region = np.defaultRegion
                                    extra.forcePathStyle = np.defaultForcePathStyle
                                    if let auto = np.defaultEndpoint(region: np.defaultRegion) {
                                        extra.endpoint = auto
                                    }
                                }
                                Spacer()
                                Button(role: .destructive) {
                                    extraBuckets.removeAll { $0.id == extra.id }
                                } label: {
                                    Image(systemName: "minus.circle.fill")
                                }
                                .buttonStyle(.plain)
                            }
                            TextField("Endpoint URL", text: $extra.endpoint).font(.caption.monospaced())
                            HStack {
                                TextField("Bucket", text: $extra.bucket).font(.caption.monospaced())
                                TextField("Region", text: $extra.region).font(.caption.monospaced())
                            }
                            HStack {
                                TextField("Access Key", text: $extra.accessKey).font(.caption.monospaced())
                                SecureField("Secret Key", text: $extra.secretKey).font(.caption.monospaced())
                            }
                            Toggle("镜像 .idex 原子指针（主云宕机自动故障转移）", isOn: $extra.mirrorIdex)
                                .font(.caption)
                        }
                        .padding(.vertical, 4)
                    }

                    Button {
                        let nextProvider: CloudProvider = extraBuckets.isEmpty ? .aws : .oss
                        extraBuckets.append(SavedBucketProfile(provider: nextProvider))
                    } label: {
                        Label("添加额外云厂商桶（横向分散 8真4诱饵）", systemImage: "plus.square.on.square")
                    }
                } header: {
                    Text("多云横向分片（可选 · 建议搭配 Resilient 模式）")
                }

                Section {
                    TextField("对端公钥行（shardveil-v1 ...）", text: $peerPublicLine, axis: .vertical)
                        .font(.caption.monospaced())
                        .lineLimit(2...4)
                    TextField("对端 SHA-256 指纹（SHA256:...，可选但推荐）", text: $peerPin)
                        .font(.caption.monospaced())
                    SecureField("预共享密钥 PSK（可选，抗量子混合加固）", text: $psk)
                } header: {
                    Text("对端密码学身份")
                }

                if let errorText {
                    Section {
                        Text(errorText)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("新建云中继通道")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        onDismissDone()
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        saveChannel()
                    }
                }
            }
            .onAppear {
                if let initialUri {
                    applyParsedUri(initialUri)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 620)
        #endif
    }

    private func applyPairingUriString(_ raw: String) {
        do {
            let parsed = try ChannelPairingUri.parse(raw)
            applyParsedUri(parsed)
            errorText = nil
        } catch {
            errorText = error.localizedDescription
        }
    }

    private func applyParsedUri(_ uri: ChannelPairingUri) {
        endpoint = uri.endpoint
        bucket = uri.bucket
        region = uri.region
        channelId = uri.channel
        displayName = uri.channel
        peerPublicLine = uri.peerIdentity
        peerPin = uri.peerPin
        if let pskB64 = uri.pskBase64, let data = Data(base64Encoded: pskB64), let s = String(data: data, encoding: .utf8) {
            psk = s
        }
        if uri.endpoint.contains("r2.cloudflarestorage.com") {
            provider = .r2
            forcePathStyle = true
        } else if uri.endpoint.contains("amazonaws.com") {
            provider = .aws
            forcePathStyle = false
        } else if uri.endpoint.contains("aliyuncs.com") {
            provider = .oss
            forcePathStyle = false
        } else if uri.endpoint.contains("myqcloud.com") {
            provider = .cos
            forcePathStyle = false
        } else if uri.endpoint.contains("backblazeb2.com") {
            provider = .b2
            forcePathStyle = true
        } else {
            provider = .custom
            forcePathStyle = true
        }
    }

    private func saveChannel() {
        let ep = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let bk = bucket.trimmingCharacters(in: .whitespacesAndNewlines)
        let cid = channelId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ep.isEmpty, !bk.isEmpty, !cid.isEmpty else {
            errorText = "请填写 Endpoint、Bucket 和 Channel ID。"
            return
        }
        do {
            let parsedPeer = try PublicIdentity.fromLine(peerPublicLine.trimmingCharacters(in: .whitespacesAndNewlines))
            let pinTrimmed = peerPin.trimmingCharacters(in: .whitespacesAndNewlines)
            if !pinTrimmed.isEmpty {
                try parsedPeer.verifyFingerprint(pinTrimmed)
            }
            let primary = SavedBucketProfile(
                name: bk,
                provider: provider,
                endpoint: ep,
                bucket: bk,
                region: region.trimmingCharacters(in: .whitespacesAndNewlines),
                accessKey: accessKey.trimmingCharacters(in: .whitespacesAndNewlines),
                secretKey: secretKey.trimmingCharacters(in: .whitespacesAndNewlines),
                forcePathStyle: forcePathStyle,
                weight: 1,
                mirrorIdex: true
            )
            let channel = SavedChannel(
                displayName: displayName.isEmpty ? cid : displayName,
                channelId: cid,
                namespace: namespace.trimmingCharacters(in: .whitespacesAndNewlines),
                mode: mode,
                encryption: encryption,
                customRealShards: customShardsEnabled ? UInt16(realShards) : nil,
                customRsParityShards: customShardsEnabled ? UInt16(rsParityShards) : nil,
                customDecoyShards: customShardsEnabled ? UInt16(decoyShards) : nil,
                routingPolicy: routingPolicy,
                preferredMagic: nil,
                maxBytesPerMinuteMB: maxBytesPerMinMB,
                primaryBucket: primary,
                extraBuckets: extraBuckets.filter { !$0.endpoint.isEmpty && !$0.bucket.isEmpty },
                peerPublicLine: parsedPeer.publicLine,
                peerPin: parsedPeer.fingerprint,
                psk: psk,
                lastEpoch: 0,
                lastEtag: nil
            )
            store.addChannel(channel)
            onDismissDone()
            dismiss()
        } catch {
            errorText = error.localizedDescription
        }
    }
}

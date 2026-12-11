import ShardVeilKit
import SwiftUI
import UniformTypeIdentifiers

struct ConversationView: View {
    @EnvironmentObject private var store: AppStore
    let channel: SavedChannel

    @State private var draft = ""
    @State private var selectedMagic: IdexMagic = .sv5mp
    @State private var showFileImporter = false
    @State private var showInspector = false
    @State private var copiedPairing = false

    private var messages: [ChatMessage] {
        store.messagesByChannel[channel.id] ?? []
    }

    private var isBusy: Bool {
        store.busyChannelIds.contains(channel.id)
    }

    private var isWatching: Bool {
        store.watchingChannelIds.contains(channel.id)
    }

    var body: some View {
        VStack(spacing: 0) {
            statusHeader

            Divider()

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 12) {
                        if messages.isEmpty {
                            VStack(spacing: 10) {
                                Image(systemName: "lock.shield")
                                    .font(.system(size: 36))
                                    .foregroundStyle(.secondary)
                                Text("通道已就绪 · 端到端零知识加密")
                                    .font(.headline)
                                Text("发送的消息将依次经过 U5SV1 双重 AEAD → AONT → 混合字典 & 8真4诱饵分片 → 公共云 S3 桶 → 五魔术头 .idex 原子提交。")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .frame(maxWidth: 420)
                            }
                            .padding(.top, 56)
                        } else {
                            ForEach(messages) { msg in
                                MessageBubble(message: msg)
                                    .id(msg.id)
                            }
                        }
                    }
                    .padding(16)
                }
                .onChange(of: messages.count) { _, _ in
                    if let last = messages.last {
                        withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
                    }
                }
            }

            Divider()

            composerBar
        }
        .navigationTitle(channel.displayName)
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Button {
                    Task { await store.pollChannel(channelId: channel.id) }
                } label: {
                    Label("拉取最新", systemImage: "arrow.clockwise")
                }
                .disabled(isBusy)

                Button {
                    store.toggleWatching(channelId: channel.id)
                } label: {
                    Label(isWatching ? "停止轮询" : "自动监听", systemImage: isWatching ? "pause.circle.fill" : "antenna.radiowaves.left.and.right")
                }

                Menu {
                    ForEach(OperationMode.allCases) { m in
                        Button {
                            var updated = channel
                            updated.mode = m
                            store.updateChannel(updated)
                        } label: {
                            if m == channel.mode {
                                Label(m.title, systemImage: "checkmark")
                            } else {
                                Text(m.title)
                            }
                        }
                    }
                    Divider()
                    Button {
                        showInspector = true
                    } label: {
                        Label("检查 .idex 原子指针", systemImage: "doc.text.magnifyingglass")
                    }
                    Button {
                        ClipboardHelper.copy(store.exportPairingUri(for: channel))
                        copiedPairing = true
                    } label: {
                        Label(copiedPairing ? "已复制配对链接" : "复制 shardveil:// 配对链接", systemImage: "link")
                    }
                    Button {
                        Task { await store.pollChannel(channelId: channel.id, fromBeginning: true) }
                    } label: {
                        Label("从历史窗口重新同步", systemImage: "clock.arrow.circlepath")
                    }
                } label: {
                    Label("更多", systemImage: "ellipsis.circle")
                }
            }
        }
        .sheet(isPresented: $showInspector) {
            IdexInspectorSheet(channel: channel)
                .environmentObject(store)
        }
        .fileImporter(isPresented: $showFileImporter, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                Task { await store.sendFile(channelId: channel.id, fileURL: url) }
            }
        }
    }

    private var statusHeader: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                pill(
                    icon: "cloud.fill",
                    text: "\(channel.cloudBadges.joined(separator: " + ")) · \(channel.totalBucketCount)桶"
                )
                pill(
                    icon: "dial.medium.fill",
                    text: channel.mode.title
                )
                let g = channel.mode.bundle.geometry
                pill(
                    icon: "square.grid.3x3.fill",
                    text: g.rs_parity_shards > 0
                        ? "\(g.real_shards)真+\(g.rs_parity_shards)RS+\(g.decoy_shards)诱饵"
                        : "\(g.real_shards)真+\(g.decoy_shards)诱饵"
                )
                if let tel = store.telemetryByChannel[channel.id] {
                    pill(
                        icon: "speedometer",
                        text: String(format: "AIMD %.1f RPS · 60s %@ / %d MiB",
                                     tel.currentRps,
                                     ByteCountFormatter.string(fromByteCount: Int64(tel.bytesLastMinute), countStyle: .file),
                                     channel.maxBytesPerMinuteMB)
                    )
                } else {
                    pill(
                        icon: "gauge.with.dots.needle.33percent",
                        text: "流量上限 \(channel.maxBytesPerMinuteMB) MiB/min"
                    )
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .background(.bar)
    }

    private func pill(icon: String, text: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: icon)
                .font(.caption2)
                .foregroundStyle(.tint)
            Text(text)
                .font(.caption.monospaced())
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(Color.secondary.opacity(0.12), in: Capsule())
    }

    private var composerBar: some View {
        HStack(spacing: 10) {
            Button {
                showFileImporter = true
            } label: {
                Image(systemName: "paperclip")
                    .font(.title3)
            }
            .buttonStyle(.borderless)
            .disabled(isBusy)

            Menu {
                ForEach(IdexMagic.allCases) { magic in
                    Button {
                        selectedMagic = magic
                    } label: {
                        if magic == selectedMagic {
                            Label(magic.displayName, systemImage: "checkmark")
                        } else {
                            Text(magic.displayName)
                        }
                    }
                }
            } label: {
                Text(selectedMagic.displayName)
                    .font(.caption.monospaced().bold())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(Color.secondary.opacity(0.15), in: RoundedRectangle(cornerRadius: 6))
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            TextField("输入端到端加密消息…", text: $draft, axis: .vertical)
                .textFieldStyle(.roundedBorder)
                .lineLimit(1...4)
                .onSubmit { sendNow() }

            Button {
                sendNow()
            } label: {
                if isBusy {
                    ProgressView()
                        .controlSize(.small)
                } else {
                    Image(systemName: "paperplane.fill")
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(isBusy || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .padding(12)
        .background(.bar)
    }

    private func sendNow() {
        let text = draft
        draft = ""
        Task {
            await store.sendMessage(channelId: channel.id, text: text, overrideMagic: selectedMagic)
        }
    }
}

private struct MessageBubble: View {
    let message: ChatMessage

    var body: some View {
        HStack {
            if message.isOutgoing { Spacer(minLength: 44) }

            VStack(alignment: message.isOutgoing ? .trailing : .leading, spacing: 5) {
                Text(message.text)
                    .font(.body)
                    .textSelection(.enabled)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(
                        message.isOutgoing ? AnyShapeStyle(.tint.opacity(0.22)) : AnyShapeStyle(Color.secondary.opacity(0.14)),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                    )

                HStack(spacing: 6) {
                    Text("#\(message.epoch)")
                    Text(message.magic.displayName)
                    Text("\(message.shardsCount)片")
                    if message.rsReconstructed > 0 {
                        Text("RS自愈+\(message.rsReconstructed)")
                            .foregroundStyle(.orange)
                    }
                    if let ms = message.elapsedMs {
                        Text("\(ms)ms")
                    }
                    Text(message.timestamp, style: .time)
                }
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
            }

            if !message.isOutgoing { Spacer(minLength: 44) }
        }
    }
}

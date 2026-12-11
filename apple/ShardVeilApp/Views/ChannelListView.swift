import ShardVeilKit
import SwiftUI

struct ChannelListView: View {
    @EnvironmentObject private var store: AppStore
    @Binding var showAddChannel: Bool
    @Binding var showIdentity: Bool

    var body: some View {
        List(selection: $store.selectedDestination) {
            Section {
                HStack(spacing: 10) {
                    Image(systemName: "network.badge.shield.half.filled")
                        .foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Serverless 代理出口")
                            .font(.subheadline.weight(.semibold))
                        Text(store.proxyProfile.mode.shortBadge + " · 扫码 / 探测")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 2)
                .tag(SidebarDestination.proxyExit)
            } header: {
                Text("流量代理 (1C / 1B / 1A)")
            }

            Section {
                if store.channels.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("尚未配置云中继通道")
                            .font(.subheadline.weight(.semibold))
                        Text("点击右上角 + 添加 Cloudflare R2 / AWS S3 / OSS / COS 通道或粘贴 shardveil:// 配对链接。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 6)
                } else {
                    ForEach(store.channels) { ch in
                        ChannelRowView(
                            channel: ch,
                            isWatching: store.watchingChannelIds.contains(ch.id),
                            isBusy: store.busyChannelIds.contains(ch.id)
                        )
                        .tag(SidebarDestination.channel(ch.id))
                        .contextMenu {
                            Button {
                                ClipboardHelper.copy(store.exportPairingUri(for: ch))
                            } label: {
                                Label("复制 shardveil:// 配对链接", systemImage: "link")
                            }
                            Button(role: .destructive) {
                                store.deleteChannel(ch.id)
                            } label: {
                                Label("删除通道", systemImage: "trash")
                            }
                        }
                    }
                    .onDelete { offsets in
                        for idx in offsets {
                            store.deleteChannel(store.channels[idx].id)
                        }
                    }
                }
            } header: {
                Text("多云 P2P 通道")
            }

            Section {
                Button {
                    showIdentity = true
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "person.badge.key.fill")
                            .foregroundStyle(.tint)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("本机 Ed25519 + X25519 身份")
                                .font(.subheadline.weight(.medium))
                            Text(String(store.identity.fingerprint.prefix(24)) + "…")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .buttonStyle(.plain)
            } header: {
                Text("密码学身份")
            }
        }
        .navigationTitle("ShardVeil")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    showAddChannel = true
                } label: {
                    Label("新建通道", systemImage: "plus")
                }
            }
            ToolbarItem(placement: .automatic) {
                Button {
                    showIdentity = true
                } label: {
                    Label("身份指纹", systemImage: "key.horizontal")
                }
            }
        }
    }
}

private struct ChannelRowView: View {
    let channel: SavedChannel
    let isWatching: Bool
    let isBusy: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(channel.displayName)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                if isBusy {
                    ProgressView()
                        .controlSize(.small)
                } else if isWatching {
                    Circle()
                        .fill(.green)
                        .frame(width: 8, height: 8)
                }
                Text(channel.mode.rawValue.uppercased())
                    .font(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.tint.opacity(0.16), in: Capsule())
                    .foregroundStyle(.tint)
            }

            HStack(spacing: 6) {
                ForEach(channel.cloudBadges, id: \.self) { badge in
                    Text(badge)
                        .font(.caption2.monospaced())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                }
                if channel.totalBucketCount > 1 {
                    Text("\(channel.totalBucketCount) 桶横向分片")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("Epoch #\(channel.lastEpoch)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }
}

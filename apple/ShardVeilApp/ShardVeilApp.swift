import ShardVeilKit
import SwiftUI

@main
struct ShardVeilApp: App {
    @StateObject private var store = AppStore()
    @State private var showAddChannel = false
    @State private var showIdentity = false

    var body: some Scene {
        WindowGroup {
            NavigationSplitView {
                ChannelListView(
                    showAddChannel: $showAddChannel,
                    showIdentity: $showIdentity
                )
            } detail: {
                if let channel = store.selectedChannel {
                    ConversationView(channel: channel)
                } else {
                    EmptyChannelPlaceholder(
                        onAddChannel: { showAddChannel = true },
                        onShowIdentity: { showIdentity = true }
                    )
                }
            }
            .environmentObject(store)
            .sheet(isPresented: $showAddChannel) {
                AddChannelSheet(initialUri: store.pendingPairingUri) {
                    store.pendingPairingUri = nil
                }
                .environmentObject(store)
            }
            .sheet(isPresented: $showIdentity) {
                IdentitySheet()
                    .environmentObject(store)
            }
            .onOpenURL { url in
                store.handleIncomingURL(url)
                if store.pendingPairingUri != nil {
                    showAddChannel = true
                }
            }
            .alert(
                "通信提示",
                isPresented: Binding(
                    get: { store.lastErrorMessage != nil },
                    set: { if !$0 { store.lastErrorMessage = nil } }
                )
            ) {
                Button("确定", role: .cancel) { store.lastErrorMessage = nil }
            } message: {
                Text(store.lastErrorMessage ?? "")
            }
            #if os(macOS)
            .frame(minWidth: 880, minHeight: 580)
            #endif
        }
        #if os(macOS)
        .defaultSize(width: 1020, height: 680)
        #endif
    }
}

private struct EmptyChannelPlaceholder: View {
    let onAddChannel: () -> Void
    let onShowIdentity: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.system(size: 56))
                .foregroundStyle(.tint)

            Text("ShardVeil · 多云点对点隐蔽通信")
                .font(.title2.bold())

            Text("默认使用 Cloudflare R2 / AWS S3 / 阿里云 OSS / 腾讯云 COS 等公共云桶作为零知识中继，无需自建服务器。内层 U5SV1 双重 AEAD + AONT + 8真4诱饵分片 + 五魔术头 .idex 原子指针，与 Rust CLI 100% 字节级互通。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 480)

            HStack(spacing: 12) {
                Button(action: onAddChannel) {
                    Label("新建云中继通道", systemImage: "plus.circle.fill")
                }
                .buttonStyle(.borderedProminent)

                Button(action: onShowIdentity) {
                    Label("查看本机身份指纹", systemImage: "key.fill")
                }
                .buttonStyle(.bordered)
            }
            .padding(.top, 4)
        }
        .padding(32)
    }
}

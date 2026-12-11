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
                switch store.selectedDestination {
                case .proxyExit:
                    ProxyExitView()
                case .channel:
                    if let channel = store.selectedChannel {
                        ConversationView(channel: channel)
                    } else {
                        EmptyChannelPlaceholder(
                            onAddChannel: { showAddChannel = true },
                            onShowIdentity: { showIdentity = true },
                            onOpenProxyExit: { store.selectedDestination = .proxyExit }
                        )
                    }
                case nil:
                    EmptyChannelPlaceholder(
                        onAddChannel: { showAddChannel = true },
                        onShowIdentity: { showIdentity = true },
                        onOpenProxyExit: { store.selectedDestination = .proxyExit }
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
    let onOpenProxyExit: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.system(size: 56))
                .foregroundStyle(.tint)

            Text("ShardVeil · 多云隐蔽通信与代理出口")
                .font(.title2.bold())

            Text("默认使用 Cloudflare R2 / AWS S3 / 阿里云 OSS / 腾讯云 COS 作为零知识中继，同时支持 Serverless / SS-over-WS 代理出口与离线 ss:// 二维码导出，与 Rust CLI / Desktop 100% 互通。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 480)

            HStack(spacing: 12) {
                Button(action: onOpenProxyExit) {
                    Label("Serverless 代理出口", systemImage: "network.badge.shield.half.filled")
                }
                .buttonStyle(.borderedProminent)

                Button(action: onAddChannel) {
                    Label("新建云中继通道", systemImage: "plus.circle")
                }
                .buttonStyle(.bordered)

                Button(action: onShowIdentity) {
                    Label("身份指纹", systemImage: "key.fill")
                }
                .buttonStyle(.bordered)
            }
            .padding(.top, 4)
        }
        .padding(32)
    }
}

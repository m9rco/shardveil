import CoreImage
import CoreImage.CIFilterBuiltins
import ShardVeilKit
import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

struct ProxyExitView: View {
    @EnvironmentObject private var store: AppStore

    @State private var draft: ServerlessProxyProfile = .default
    @State private var isProbing = false
    @State private var probeResult: EdgeProbeResult?
    @State private var copiedHint: String?
    @State private var showSecret = false

    private let ciContext = CIContext()

    var body: some View {
        Form {
            Section {
                Picker("代理入口模式", selection: $draft.mode) {
                    ForEach(ServerlessExitMode.allCases) { mode in
                        Text(mode.displayTitle).tag(mode)
                    }
                }
                .pickerStyle(.segmented)

                Text(draft.mode.summaryDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } header: {
                Text("Serverless / WebSocket 代理出口 (1C / 1B / 1A)")
            }

            Section {
                TextField("节点显示名称", text: $draft.name)

                if draft.mode == .r2S3LongPoll {
                    TextField("S3 通道名称（对应左侧通道或 CLI profile）", text: $draft.s3ChannelName)
                        .font(.body.monospaced())
                } else {
                    TextField(
                        draft.mode == .ssWs ? "wss://your-node.example.com/ss" : "wss://your-worker.example.com/ws",
                        text: $draft.endpointUrl
                    )
                    .font(.body.monospaced())
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                    .autocorrectionDisabled(true)

                    HStack {
                        if showSecret {
                            TextField(
                                draft.mode == .ssWs ? "Shadowsocks 密码 (aes-256-gcm)" : "Worker Bearer Token",
                                text: $draft.passwordOrToken
                            )
                            .font(.body.monospaced())
                        } else {
                            SecureField(
                                draft.mode == .ssWs ? "Shadowsocks 密码 (aes-256-gcm)" : "Worker Bearer Token",
                                text: $draft.passwordOrToken
                            )
                            .font(.body.monospaced())
                        }
                        Button {
                            showSecret.toggle()
                        } label: {
                            Image(systemName: showSecret ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                    }
                }

                Stepper("桌面本地监听端口: \(draft.localListenPort)", value: $draft.localListenPort, in: 1024...65535)

                HStack(spacing: 12) {
                    Button {
                        store.updateProxyProfile(draft)
                        flashCopied("已保存代理配置")
                    } label: {
                        Label("保存配置", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        Task {
                            store.updateProxyProfile(draft)
                            isProbing = true
                            probeResult = await ServerlessEdgeProbe.probe(profile: draft)
                            isProbing = false
                        }
                    } label: {
                        if isProbing {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("实时连通性探测", systemImage: "antenna.radiowaves.left.and.right")
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(isProbing)
                }

                if let probe = probeResult {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            Label(
                                probe.healthOk ? "Healthz OK (\(probe.healthRttMs ?? 0) ms)" : "Healthz 异常",
                                systemImage: probe.healthOk ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
                            )
                            .foregroundStyle(probe.healthOk ? .green : .orange)
                            .font(.caption.bold())

                            if draft.mode != .r2S3LongPoll {
                                Label(
                                    probe.wsUpgradeOk ? "WS 握手 OK (\(probe.wsRttMs ?? 0) ms)" : "WS 未就绪",
                                    systemImage: probe.wsUpgradeOk ? "bolt.fill" : "xmark.circle.fill"
                                )
                                .foregroundStyle(probe.wsUpgradeOk ? .green : .red)
                                .font(.caption.bold())
                            }
                        }
                        Text(probe.detail)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }

                if let copiedHint {
                    Text(copiedHint)
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            } header: {
                Text("连接参数与健康探测")
            }

            if draft.mode == .ssWs {
                ssQrAndExportSection
            }

            Section {
                let cliCmd = ServerlessProxyExporter.desktopCliCommand(for: draft)
                Text(cliCmd)
                    .font(.caption2.monospaced())
                    .textSelection(.enabled)

                Button {
                    ClipboardHelper.copy(cliCmd)
                    flashCopied("已复制桌面 CLI 命令")
                } label: {
                    Label("复制桌面端启动命令 (macOS / Win / Linux)", systemImage: "terminal")
                }
            } header: {
                Text("跨端 CLI / 桌面端联动")
            }

            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("iOS 免 $99 开发者账号推荐路径")
                        .font(.subheadline.bold())
                    Text("直接使用上方 Entry 1C 生成的原生 `ss://` 二维码，通过 Shadowrocket / Stash / Surge / Clash Mi 扫码即可在 iPhone 上开启系统级全局代理，无需签名 NetworkExtension。")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Divider()

                    Text("系统级 VPN 扩展骨架（NEPacketTunnelProvider）")
                        .font(.subheadline.bold())
                    Text("仓库已内置 `apple/ShardVeilTunnelExtension/PacketTunnelProvider.swift` 并通过 App Group `group.io.github.m9rco.shardveil` 共享本页保存的代理配置。拥有 Apple 付费开发者账号后，按同目录 README 在 Xcode 启用 Network Extension 能力即可原生托管系统 VPN。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            } header: {
                Text("iOS 系统全局代理与 VPN 扩展")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Serverless 代理出口")
        .onAppear {
            draft = store.proxyProfile
        }
        .onChange(of: store.proxyProfile) { _, updated in
            if updated != draft {
                draft = updated
            }
        }
    }

    @ViewBuilder
    private var ssQrAndExportSection: some View {
        Section {
            if let bundle = try? ServerlessProxyExporter.buildSSBundle(
                endpointUrl: draft.endpointUrl,
                password: draft.passwordOrToken,
                tag: draft.name
            ) {
                VStack(alignment: .center, spacing: 12) {
                    if let qrImage = generateQRImage(from: bundle.ssUri) {
                        qrImage
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 196, height: 196)
                            .padding(12)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                            .shadow(radius: 2)
                    }
                    Text("\(bundle.server):\(bundle.port)\(bundle.path) · \(bundle.cipher) · \(bundle.tls ? "TLS" : "Plain WS")")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)

                HStack(spacing: 10) {
                    Button {
                        ClipboardHelper.copy(bundle.ssUri)
                        flashCopied("已复制 ss:// SIP003 链接")
                    } label: {
                        Label("复制 ss://", systemImage: "qrcode")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        ClipboardHelper.copy(bundle.clashYaml)
                        flashCopied("已复制 Clash YAML")
                    } label: {
                        Label("Clash YAML", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        ClipboardHelper.copy(bundle.singboxJson)
                        flashCopied("已复制 Sing-box JSON")
                    } label: {
                        Label("Sing-box", systemImage: "curlybraces")
                    }
                    .buttonStyle(.bordered)
                }

                DisclosureGroup("查看完整 ss:// 与 Clash YAML") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(bundle.ssUri)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                        Divider()
                        Text(bundle.clashYaml)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                Text("填写有效的 Entry 1C WebSocket 端点（如 wss://node.example.com/ss）与密码后，将自动离线生成可扫码的 `ss://` 二维码与 Clash / Sing-box 配置。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("原生离线二维码与客户端配置导出 (SIP002 / SIP003)")
        }
    }

    private func flashCopied(_ text: String) {
        copiedHint = text
        Task {
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            if copiedHint == text {
                copiedHint = nil
            }
        }
    }

    private func generateQRImage(from string: String) -> Image? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = ciContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        #if canImport(UIKit)
        return Image(uiImage: UIImage(cgImage: cgImage))
        #elseif canImport(AppKit)
        return Image(nsImage: NSImage(cgImage: cgImage, size: NSSize(width: 200, height: 200)))
        #else
        return nil
        #endif
    }
}

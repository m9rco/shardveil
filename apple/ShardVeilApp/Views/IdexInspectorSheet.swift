import ShardVeilKit
import SwiftUI

struct IdexInspectorSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss
    let channel: SavedChannel

    @State private var inspection: IdexInspection?
    @State private var loading = true
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            Group {
                if loading {
                    ProgressView("正在拉取并认证云桶 .idex 原子指针…")
                } else if let errorText {
                    VStack(spacing: 12) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.largeTitle)
                            .foregroundStyle(.orange)
                        Text(errorText)
                            .font(.callout)
                            .multilineTextAlignment(.center)
                    }
                    .padding()
                } else if let info = inspection {
                    Form {
                        Section("原子指针概览") {
                            row("5 字节魔术头", info.magic.displayName)
                            row("所在桶", info.bucketName)
                            row("S3 对象键", info.s3Key)
                            row("Generation", "\(info.document.generation)")
                            row("当前 Epoch", "#\(info.document.current.epoch)")
                            row("ETag (CAS)", info.etag)
                            row("密文大小", "\(info.rawBytesLen) B")
                        }

                        Section("密码学承诺与分片几何") {
                            let cur = info.document.current
                            row("Codebook ID", Data(cur.codebook_id).hexString)
                            row("AONT 长度", "\(cur.aont_len) B")
                            row("分片几何", "\(cur.geometry.real_shards) 真 + \(cur.geometry.rs_parity_shards) RS + \(cur.geometry.decoy_shards) 诱饵 (条带 \(cur.geometry.stripe_size)B)")
                            row("前序防回滚哈希", Data(info.document.prev_idex_hash.prefix(16)).hexString + "…")
                            row("分片根哈希", Data(cur.shard_root_hash.prefix(16)).hexString + "…")
                        }

                        if !info.document.history.isEmpty {
                            Section("滑动历史窗口 (\(info.document.history.count) 条)") {
                                ForEach(info.document.history, id: \.epoch) { c in
                                    HStack {
                                        Text("Epoch #\(c.epoch)")
                                            .font(.callout.monospaced())
                                        Spacer()
                                        Text("AONT \(c.aont_len)B · \(c.geometry.shardCount)片")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }

                        if !info.document.extensions.isEmpty {
                            Section("U5S2C 扩展 TLV (\(info.document.extensions.count) 项)") {
                                ForEach(Array(info.document.extensions.enumerated()), id: \.offset) { _, ext in
                                    row(String(format: "0x%04X (%@)", ext.tag, ext.critical ? "critical" : "optional"),
                                        String(data: Data(ext.value), encoding: .utf8) ?? Data(ext.value).hexString)
                                }
                            }
                        }
                    }
                    .formStyle(.grouped)
                } else {
                    Text("云桶中尚未产生 .idex 指针（发送第一条消息后自动创建）")
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(".idex 原子指针检查器")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
            .task {
                await refresh()
            }
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 500)
        #endif
    }

    private func row(_ key: String, _ value: String) -> some View {
        HStack {
            Text(key)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }

    private func refresh() async {
        loading = true
        defer { loading = false }
        do {
            inspection = try await store.inspectIdex(channelId: channel.id)
            errorText = nil
        } catch {
            errorText = error.localizedDescription
        }
    }
}

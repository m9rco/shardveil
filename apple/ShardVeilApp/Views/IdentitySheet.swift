import ShardVeilKit
import SwiftUI

struct IdentitySheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss

    @State private var importSeedB64 = ""
    @State private var showSeedBackup = false
    @State private var copiedLabel: String?
    @State private var errorMsg: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("SHA-256 指纹 (Pin)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(store.identity.fingerprint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                    Button {
                        ClipboardHelper.copy(store.identity.fingerprint)
                        copiedLabel = "已复制 SHA-256 指纹"
                    } label: {
                        Label("复制指纹", systemImage: "doc.on.doc")
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("公开身份行（供 Rust CLI `shardveil channel add --peer` 使用）")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(store.identity.publicLine)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                    Button {
                        ClipboardHelper.copy(store.identity.publicLine)
                        copiedLabel = "已复制 shardveil-v1 公钥行"
                    } label: {
                        Label("复制公钥行", systemImage: "key.viewfinder")
                    }

                    if let copiedLabel {
                        Text(copiedLabel)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                } header: {
                    Text("本机 Ed25519 + X25519 公钥")
                }

                Section {
                    Toggle("显示 32 字节主种子（与 `shardveil init --seed-b64` 兼容）", isOn: $showSeedBackup)
                    if showSeedBackup {
                        Text(store.identity.masterSeedBase64)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                        Button {
                            ClipboardHelper.copy(store.identity.masterSeedBase64)
                            copiedLabel = "已复制主种子 Base64"
                        } label: {
                            Label("复制主种子", systemImage: "square.and.arrow.up")
                        }
                    }

                    HStack {
                        TextField("导入 32B Base64 主种子", text: $importSeedB64)
                            .font(.caption.monospaced())
                        Button("导入") {
                            do {
                                let id = try IdentityKeyPair.fromMasterSeedBase64(importSeedB64)
                                store.updateIdentity(id)
                                importSeedB64 = ""
                                errorMsg = nil
                                copiedLabel = "已切换到导入身份"
                            } catch {
                                errorMsg = error.localizedDescription
                            }
                        }
                        .disabled(importSeedB64.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    Button(role: .destructive) {
                        if let fresh = try? IdentityKeyPair.generate() {
                            store.updateIdentity(fresh)
                            copiedLabel = "已生成全新身份密钥"
                        }
                    } label: {
                        Label("重新生成全新身份密钥", systemImage: "arrow.triangle.2.circlepath")
                    }

                    if let errorMsg {
                        Text(errorMsg).font(.caption).foregroundStyle(.red)
                    }
                } header: {
                    Text("种子备份与跨设备同步")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("本机身份密钥")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("完成") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 480)
        #endif
    }
}

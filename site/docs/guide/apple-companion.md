---
title: "iOS / macOS 原生伴侣端"
description: "零 FFI 纯 Swift + Apple CryptoKit 原生客户端，与 Rust CLI 字节级互通，默认多云 P2P 中继"
---
# iOS / macOS 原生伴侣端（`ShardVeilKit` + `ShardVeilApp`）

ShardVeil 提供**零 FFI、纯 Swift + Apple `CryptoKit`** 实现的原生 **iOS 17+ / iPadOS 17+ / macOS 14+** 伴侣端应用，与 Rust `shardveil` CLI 在密码学线缆格式、混合字典、分片路由与 `.idex` 原子指针上实现 **100% 字节级互通**。

> **默认多云点对点（P2P）**：App 默认采用 **Cloudflare R2（零出口费）** / **AWS S3** / **阿里云 OSS** / **腾讯云 COS** / **Backblaze B2** 等公有云对象存储作为零知识中继，**无需部署任何自建服务器**；仅在私有化/离线场景下可选填入自建 `shardveil-s3` 地址。

---

## 核心特性

- **零 FFI 纯 Swift 协议引擎（`apple/ShardVeilKit`）**：
  - 原生 Apple `CryptoKit` 实现 `Ed25519` + `X25519` + `HKDF-SHA256` + `AES-256-GCM` + `ChaCha20-Poly1305` 双层认证加密（`U5SV1`），搭配 Apple `Compression` 框架实现 RFC 1951 原生 Raw DEFLATE。
  - 零第三方依赖纯 Swift 实现 `BLAKE3`（含 `deriveKey` 与流式 XOF）、`AONT` 全有或全无变换、内置 16 页双射 `Codebook`（ID `f9c5100f911eaa4cec4571a78e5acd96`，与 Rust 逐字节一致）。
  - 纯 Swift `GF(2⁸)` 系统化 Vandermonde `Reed-Solomon` 纠删码与多桶 `KeyedSpread` / `RoundRobin` / `Weighted` 横向分片路由。
  - 完整支持五魔术头 `.idex` 原子指针（`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C`）平滑切换、防回滚哈希链、未知非关键 TLV 兼容与 `.idex` 跨云镜像故障转移。
  - 内置每桶独立 `actor` 动态 AIMD 速率控制器与 60 秒滑动字节成本护栏。
- **跨平台通用 SwiftUI 体验（`apple/ShardVeilApp`）**：
  - 单套代码同时构建 **iOS 17+**（iPhone / iPad）与 **macOS 14+**（Apple Silicon & Intel Universal），共享 `NavigationSplitView` 交互与 Keychain 身份密钥持久化。
  - 支持直接响应 `shardveil://channel?...` 深链，一键导入 Rust CLI 导出的云中继通道配置与 SHA-256 指纹 Pin。
  - 内置实时 `.idex` 原子指针检查器、运行模式一键切换（`ghost` / `balanced` / `resilient` / `turbo`）、加密文本与文件收发。
  - **新增 Serverless 代理出口面板（`ProxyExitView`）**：支持 `1C SS-over-WS` / `1B Worker WS` / `1A R2 S3` 参数配置、原生 `CoreImage` (`CIQRCodeGenerator`) 离线 `ss://` 二维码生成（供 iPhone 免 \$99 开发者账号直接被 Shadowrocket / Stash / Surge / Clash Mi 扫码接管全局代理）、一键复制 Clash YAML / Sing-box JSON 与桌面 CLI 命令，以及实时 `/_shardveil/healthz` + WebSocket 握手连通性探测。
  - **内置系统 VPN 扩展骨架（`apple/ShardVeilTunnelExtension/`）**：提供标准 `NEPacketTunnelProvider` 实现并通过 App Group `group.io.github.m9rco.shardveil` 共享配置；默认保持未启用以保证免签名 CI 构建绿灯，持有付费 Apple Developer 账号的团队可按目录内 README 在 Xcode 一键开启系统级 VPN。

---

## 与 Rust CLI 30 秒跨端配对（以 Cloudflare R2 为例）

### 1. 在桌面端（Rust CLI）初始化并导出配对链接

```sh
shardveil init
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <APPLE_APP_PUBLIC_LINE>" --mode balanced

shardveil channel uri ops
# 输出: shardveil://channel?endpoint=...&bucket=edge-r2&region=auto&channel=ops&peer=...&pin=SHA256:...
```

### 2. 在 iOS / macOS App 中导入通道

1. 打开 ShardVeil App，点击右上角 **身份指纹（🔑）** 复制本机 `shardveil-v1 ...` 公钥行发给 Rust 端（或将 Rust 端主种子通过 Base64 同步）。
2. 点击 **新建通道（+）** → **「从剪贴板一键导入 Rust CLI 配对链接」**（或在 Safari / 备忘录中直接点击 `shardveil://channel?...` 唤起 App）。
3. 填入你的云桶 `Access Key` / `Secret Key`（可按需挂载第 2、第 3 个云厂商桶并切换 `Resilient` 模式开启跨云 RS 容灾），保存即可立即收发端到端加密消息与文件！

---

## 下载预构建产物或本地 XcodeGen 构建

每次 GitHub Release 会自动附带 Apple 伴侣端产物：
- **macOS 14+**：`ShardVeil-macOS.zip`（Ad-hoc 签名通用二进制；若遇 Gatekeeper 提示可执行 `xattr -cr /Applications/ShardVeil.app`）
- **iOS 17+**：`ShardVeil-iOS-unsigned.ipa`（可用 AltStore / Sideloadly / Xcode 个人 Apple ID 重签安装）

### 本地编译、测试与真机安装

需要安装 Xcode 16+ 与 [XcodeGen](https://github.com/yonaskolb/XcodeGen)（`brew install xcodegen`）：

```sh
# 1. 运行纯 Swift ShardVeilKit 单元测试
./scripts/build-apple.sh test

# 2. 运行真实双向 Rust <-> Swift 跨语言互通测试（含 8+4、8+4+4 RS、DEFLATE、U5S2C）
./scripts/test-apple-parity.sh

# 3. 生成 Xcode 工程并用 Xcode 打开（支持直接选择个人 Team 签名运行到 iPhone / Mac）
./scripts/build-apple.sh generate
open apple/ShardVeil.xcodeproj

# 4. 命令行打包未签名 iOS IPA 或 macOS App
./scripts/build-apple.sh ipa
./scripts/build-apple.sh macos-zip
```

如需命令行直接签名并安装到已连接 USB 的 iPhone，可在 `apple/LocalSigning.xcconfig`（已 gitignore）填入自己的开发团队：

```ini
DEVELOPMENT_TEAM = YOUR_TEAM_ID
PRODUCT_BUNDLE_IDENTIFIER = com.yourname.shardveil
```

然后执行：

```sh
./scripts/build-apple.sh install <DEVICE_UDID>
```

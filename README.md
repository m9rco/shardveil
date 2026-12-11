<p align="center">
  <img src="assets/logo.png" width="156" height="156" alt="ShardVeil Veil-Octopus Mascot" />
</p>

<h1 align="center">ShardVeil</h1>

<p align="center">
  <strong>Zero-Knowledge End-to-End Covert Communication, Traffic Proxy &amp; SSH Tunnel over Multi-Cloud S3</strong><br />
  面向多云对象存储的 Rust 零知识端到端隐蔽通信、混合流量代理（SOCKS5 + HTTP/HTTPS）与 SSH 隧道协议
</p>

<p align="center">
  <strong>简体中文</strong> · <a href="README.en.md">English</a> · <a href="https://m9rco.github.io/shardveil/">中文文档站</a> · <a href="https://m9rco.github.io/shardveil/en/">English Docs</a>
</p>

<p align="center">
  <a href="https://github.com/m9rco/shardveil/actions/workflows/ci.yml"><img src="https://github.com/m9rco/shardveil/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://m9rco.github.io/shardveil/"><img src="https://img.shields.io/badge/Docs-ZH%20%7C%20EN-06b6d4?logo=vitepress" alt="Docs" /></a>
  <a href="https://github.com/m9rco/shardveil/releases"><img src="https://img.shields.io/github/v/release/m9rco/shardveil?color=10b981" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20iOS%20%7C%20Linux%20%7C%20Windows-333333" alt="Platform" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT" />
</p>

---

**ShardVeil** 延续 [tmux-link](https://github.com/m9rco/tmux-link) 与 [Redlander](https://github.com/m9rco/redlander) 的零知识点对点思路，将通信与代理载体彻底下沉为**标准云对象存储 S3 接口**——**默认免自建服务器**，绝大多数场景直接以**公有云厂商桶**（Cloudflare R2、AWS S3、阿里云 OSS、腾讯云 COS、Backblaze B2）作为零知识中继进行点对点通信；自建 S3 服务端 `shardveil-s3` 仅作为可选附加功能，供离线/内网/纯内存无痕场景使用。

> 🐙 **品牌吉祥物（Veil-Octopus 面纱小章鱼）**：8 条触手对应 **8 个真实分片**，4 颗琥珀气泡对应 **4 个诱饵分片**，额前伪装面纱与 `.idex` 棱晶象征混合字典与原子指针。  
> 📖 **中英文双语在线文档站**：**[中文站](https://m9rco.github.io/shardveil/)** · **[English](https://m9rco.github.io/shardveil/en/)**

---

## 核心能力

- **默认多云 S3 横向分片**：内置 `r2` / `aws` / `oss` / `cos` / `b2` / `custom` 预设，将真实片、可选 RS 校验片与诱饵片按 `KeyedSpread` 角色均衡分散至不同云厂商桶，**单云沦陷零泄露**。
- **隐蔽混合流量代理（SOCKS5 + HTTP/HTTPS）+ SSH 隧道**：`proxy-client` / `proxy-server` 提供单端口混合代理（默认 `127.0.0.1:10808`，自动识别 **SOCKS5 RFC 1928/1929**、**HTTPS `CONNECT`** 与 **明文 HTTP 代理**），远端 DNS 解析零本地泄露、20ms 多流合并降本，并支持 `--auth`、`--block-private`（防 SSRF）、`--allow-host` / `--deny-host`；同时保留静态 `tunnel-server` / `tunnel-client` 适配 SSH 等固定端口。
- **纵深隐蔽密码学栈**：`U5SV1` 双层认证加密（`AES-256-GCM` 内嵌 `ChaCha20-Poly1305` + `Ed25519` + 临时 `X25519` + 可选 `PSK`）→ `AONT` 全有或全无变换（防中间人部分截获）→ 内置/自定义混合组装字典（16 页双射 S-Box + 拟真路径/容器头）→ 条带交错 + **8 真 4 诱饵**固定 `N - 1` 分片 → **五魔术头原子指针 `.idex`**（`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` 无锁 CAS 平滑兼容）。
- **可选 Reed-Solomon GF(2⁸) 容灾与动态 AIMD 成本护栏**：`--mode resilient` 容忍任一整家云厂商宕机无感自愈；每桶独立 AIMD 动态防限流 + 60 秒滑动流量预算上限 + `304 Not Modified` 零流量轮询。
- **多端 CLI + 原生 iOS / macOS 伴侣端**：CI 自动构建 8 个桌面/服务器目标平台（一键安装并默认写入 Bash/Zsh/Fish/PowerShell 补全），并提供**零 FFI 纯 Swift + Apple `CryptoKit` 的原生 iOS 17+ / macOS 14+ 伴侣端**（`apple/`），与 Rust CLI 100% 字节级互通。

---

## 安全 vs 性能模式选择（`--mode`）

| 模式 | 分片布局 (`K+P+D`) | 单片填充量子 | 并发 | 诱饵掩护读 | 动态 AIMD 速率 | 60s 流量护栏 | 典型场景 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | 全量 (`12`) | `1..8 req/s` | `8 MiB/min` | 极致隐蔽、严苛流量分析对抗 |
| **`balanced`** *(默认)* | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | 全量 (`12`) | `2..32 req/s` | `32 MiB/min` | 隐蔽、安全、成本与延迟最佳平衡 |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | 全量 (`16`) | `2..40 req/s` | `64 MiB/min` | **三云多桶高可用**、整云宕机无感自愈 |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | 跳过 (`-33%`) | `4..96 req/s` | `128 MiB/min` | **流量代理（SOCKS5/HTTP）& SSH 隧道**、极致省流 |

---

## 一键安装（默认仅装客户端 + 自动写入 Shell Completion）

**macOS / Linux**（自动识别架构与 glibc/musl，校验 `SHA256SUMS`，默认写入 Bash/Zsh/Fish 补全）：

```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
```

**Windows PowerShell**（自动识别 x64/ARM64，加入 PATH 并注册 PowerShell 补全）：

```powershell
irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex
```

> 可选附加功能：如需同时安装自建零知识 S3 服务端 `shardveil-s3`，加参数 `--role both`（Windows 用 `-Role both`）；Linux 强制静态包加 `--libc musl`。

---

## 30 秒多云实战（消息 / 文件 / 混合流量代理 / SSH 隧道）

```sh
# 1. 双端初始化本地身份并交换公钥指纹
shardveil init

# 2. 创建主频道（以 Cloudflare R2 零出口费桶为主桶，可挂载 AWS S3 / OSS 横向分片）
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <PEER_PUB>" --mode resilient --max-mb-per-min 32

shardveil channel add-bucket ops --label aws-us --provider aws --region us-east-1 \
  --bucket edge-aws --access-key "$AWS_AK" --secret-key "$AWS_SK"
shardveil channel add-bucket ops --label oss-hk --provider oss --region cn-hongkong \
  --bucket edge-oss --access-key "$OSS_AK" --secret-key "$OSS_SK"

# 3. 混合流量代理（单端口自动支持 SOCKS5h 远端 DNS + HTTP/HTTPS CONNECT）
shardveil proxy-server ops --block-private                      # 远端出口节点
shardveil proxy-client ops --listen 127.0.0.1:10808             # 本机入口端口
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h 零本地 DNS 泄露
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS 代理

# 4. 固定目标 SSH 隧道 & 加密消息/文件
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo  # 内网 SSH 出口
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
shardveil send ops "hello multi-cloud shardveil"
shardveil send ops --file ./secret.tar.gz && shardveil recv ops --out-dir ./received
```

---

## 文档站与开发测试

- **在线双语文档站**：[简体中文](https://m9rco.github.io/shardveil/) · [English](https://m9rco.github.io/shardveil/en/)
  - [快速开始](https://m9rco.github.io/shardveil/guide/quickstart) · [隐蔽流量代理（SOCKS5/HTTP）](https://m9rco.github.io/shardveil/guide/traffic-proxy) · [模式与动态限速](https://m9rco.github.io/shardveil/guide/modes-and-rate-control) · [iOS / macOS 伴侣端](https://m9rco.github.io/shardveil/guide/apple-companion) · [Reed-Solomon 与多云路由](https://m9rco.github.io/shardveil/guide/reed-solomon-multibucket) · [协议规范 v1](https://m9rco.github.io/shardveil/guide/protocol) · [可选自建 `shardveil-s3`](https://m9rco.github.io/shardveil/guide/s3-server)
- **本地验证**：`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked && ./scripts/test-e2e.sh && ./scripts/test-apple-parity.sh`

## License

MIT © 2026 Marco

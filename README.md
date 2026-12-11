<p align="center">
  <img src="assets/logo.png" width="156" height="156" alt="ShardVeil Veil-Octopus Mascot" />
</p>

<h1 align="center">ShardVeil</h1>

<p align="center">
  <strong>Zero-Knowledge End-to-End Covert Communication, Traffic Proxy &amp; SSH Tunnel over Cloud S3</strong><br />
  面向公有云对象存储的 Rust 零知识端到端隐蔽通信、混合流量代理（SOCKS5 + HTTP/HTTPS）与 SSH 隧道协议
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

**ShardVeil** 延续 [tmux-link](https://github.com/m9rco/tmux-link) 与 [Redlander](https://github.com/m9rco/redlander) 的零知识点对点思路，将通信与代理载体下沉为**标准云对象存储 S3 接口**——**默认只需任意单个公有云桶即可开箱即用**（腾讯云 COS、Cloudflare R2、AWS S3、阿里云 OSS、Backblaze B2），无需自建服务器；同时提供**多云横向分片 + Reed-Solomon 容灾**与**自建零知识服务端 `shardveil-s3`** 作为按需启用的可选扩展能力。

> 🐙 **品牌吉祥物（Veil-Octopus 面纱小章鱼）**：8 条触手对应 **8 个真实分片**，4 颗琥珀气泡对应 **4 个诱饵分片**，额前头带与 `.idex` 棱晶象征混合字典与原子指针。  
> 📖 **中英文双语在线文档站**：**[中文站](https://m9rco.github.io/shardveil/)** · **[English](https://m9rco.github.io/shardveil/en/)**

---

## 核心能力

- **默认单云公有桶点对点（零运维）**：内置 `cos` / `r2` / `aws` / `oss` / `b2` / `custom` 预设，单桶即完整落地 8 真 4 诱饵加密通信、文件传输、混合流量代理与 SSH 隧道。
- **纵深隐蔽密码学栈**：`U5SV1` 双层认证加密（`AES-256-GCM` 内嵌 `ChaCha20-Poly1305` + `Ed25519` + 临时 `X25519` + 可选 `PSK`）→ `AONT` 全有或全无变换（防中间人部分截获）→ 内置/自定义混合组装字典（16 页双射 S-Box + 拟真路径/容器头）→ 条带交错 + **8 真 4 诱饵**固定 `N - 1` 分片 → **五魔术头原子指针 `.idex`**（`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` 无锁 CAS 平滑兼容）。
- **隐蔽混合流量代理（SOCKS5 + HTTP/HTTPS）+ SSH 隧道**：`proxy-client` / `proxy-server` 单端口自动识别 **SOCKS5h（远端 DNS 零泄露）**、**HTTPS `CONNECT`** 与 **明文 HTTP 代理**，内置 20ms 多流合并、`--auth` 鉴权与 `--block-private` SSRF 出口防护。
- **动态 AIMD 速率与云费用护栏**：每桶独立 AIMD 自适应防限流（遇 `429`/`503` 自动半减退避）+ 60 秒滑动流量预算上限 + `304 Not Modified` 零流量空闲轮询。
- **高阶扩展（按需启用）**：支持**多云多桶横向分片（`KeyedSpread`）+ Reed-Solomon GF(2⁸) 容灾**（单云沦陷零泄露、整云宕机无损自愈），并可选附带自建零知识服务端 `shardveil-s3`。
- **多端 CLI + 原生 iOS / macOS 伴侣端**：CI 自动构建 8 个桌面/服务器目标平台（默认写入 Bash/Zsh/Fish/PowerShell 补全），并提供**零 FFI 纯 Swift + Apple `CryptoKit` 原生 iOS 17+ / macOS 14+ 伴侣端**（`apple/`）。

---

## 实测 Benchmark（单云 · 腾讯云 COS `ap-guangzhou`）

以下为 `--release` 优化版本在**单云腾讯云 COS（`ap-guangzhou`，虚拟主机风格 + AWS SigV4 + TLS Keep-Alive，不可压缩随机载荷）**上的实测数据（使用 [`s3_bench`](crates/shardveil-core/examples/s3_bench.rs) 采集，任何人可在自己的云桶一键复现）：

### 1. 四档模式实测对比（`1 KiB` 不可压缩随机载荷 · 单云 COS）

| 模式 (`--mode`) | 分片布局 (`K+P+D`) | 单片大小 | 诱饵掩护读 | Send P50 / Avg | Recv P50 / Avg | 单次总传输 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `8 + 0 + 4` (`12`) | `288 B` | 跳过 (`-33%`) | **489 ms** / 602 ms | **302 ms** / 304 ms | `3.4 KiB` | **流量代理（SOCKS5/HTTP）& SSH 隧道**、省流低延迟 |
| **`balanced`** *(默认)* | `8 + 0 + 4` (`12`) | `4,128 B` | 全量 (`12`) | **781 ms** / 775 ms | **607 ms** / 610 ms | `48.4 KiB` | 隐蔽、安全、成本与延迟最佳平衡 |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4,128 B` | 全量 (`16`) | **911 ms** / 892 ms | **678 ms** / 688 ms | `64.5 KiB` | 高丢包自愈 / **多云扩展整云宕机容灾** |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16,416 B` | 全量 (`12`) | **2,338 ms** / 2,334 ms | **1,882 ms** / 1,874 ms | `192.4 KiB` | 极致隐蔽、严苛流量分析与时序对抗 |

### 2. 载荷吞吐扩展与传输放大率（单云 COS · 不可压缩随机字节）

| 模式 | 明文载荷 | Send Avg | Recv Avg | 有效上行吞吐 | 有效下行吞吐 | 线缆放大率 |
| --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `1 KiB` | `433 ms` | `294 ms` | `2.3 KiB/s` | `3.4 KiB/s` | `3.38x` |
| **`turbo`** | `32 KiB` | `498 ms` | `317 ms` | `64.3 KiB/s` | `101.1 KiB/s` | `1.54x` |
| **`turbo`** | `256 KiB` | `544 ms` | `344 ms` | `470.9 KiB/s` | `744.4 KiB/s` | `1.50x` |
| **`turbo`** | `1 MiB` | `686 ms` | `421 ms` | **`1.46 MiB/s`** | **`2.37 MiB/s`** | **`1.50x`** |
| **`balanced`** | `32 KiB` | `786 ms` | `616 ms` | `40.7 KiB/s` | `51.9 KiB/s` | `1.54x` |
| **`balanced`** | `256 KiB` | `825 ms` | `588 ms` | `310.2 KiB/s` | `435.5 KiB/s` | `1.50x` |
| **`balanced`** | `1 MiB` | `980 ms` | `673 ms` | **`1.02 MiB/s`** | **`1.49 MiB/s`** | **`1.50x`** |

### 3. 关键微基准（CPU 密码学开销 / 空闲零流量轮询 / 混合代理 RTT）

- **本地 CPU 全套加解密 + 分片流水线（Apple Silicon `--release`）**：
  - `1 KiB`：`0.63 ms` 封装 / `0.46 ms` 解包（`8+4`）；`0.74 ms` / `0.47 ms`（`8+4+4 RS`）—— 本地密码学开销 `< 1 ms`，几乎为零。
  - `1 MiB`：**`58.7 MB/s`** 封装（`17.0 ms`） / **`73.0 MB/s`** 解包（`13.7 ms`）；开启 `RS(8+4)` 仍达 **`48.5 / 67.7 MB/s`**。
- **空闲 `.idex` 条件轮询（`If-None-Match` → `304 Not Modified`）**：**P50 `73.5 ms` / P95 `84.2 ms`**，响应体 **`0 B`**，长驻 `watch` / `proxy-server` 几乎零下行流量费。
- **线缆放大率收敛**：载荷 ≥ 32 KiB 后快速收敛至 8 真 4 诱饵理论下界 **`1.50x`**（文本/JSON 等可压缩载荷经内层 RFC 1951 DEFLATE 后更低）。
- **混合流量代理实测（单云 COS `turbo`）**：完整 `SOCKS5h` / `HTTP CONNECT` 首次建连 + HTTP 往返约 **`3.3–3.4 s`**（包含 `OPEN` → `ACK` → `DATA` → 响应两轮双向 S3 提交），长连接流式传输遵循上表 `1.46 / 2.37 MiB/s` 批量吞吐。

<details>
<summary>在你的云桶上复现同款 Benchmark</summary>

```sh
SHARDVEIL_BENCH_PROVIDER=cos \
SHARDVEIL_BENCH_REGION=ap-guangzhou \
SHARDVEIL_BENCH_BUCKET=your-bucket \
SHARDVEIL_BENCH_ACCESS_KEY="$COS_AK" \
SHARDVEIL_BENCH_SECRET_KEY="$COS_SK" \
cargo run --release -p shardveil-core --example s3_bench
# 测试结束后会自动清理全部临时对象（支持 cos / r2 / aws / oss / b2 / custom）
```

</details>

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

## 30 秒单云上手（以单个腾讯云 COS 桶为例；多云按需扩展）

```sh
# 1. 双端初始化本地身份并交换公钥行
shardveil init

# 2. 创建单云频道（默认仅需 1 个公有云桶；同样支持 --provider r2 / aws / oss / b2）
shardveil channel add ops \
  --provider cos --region ap-guangzhou --bucket your-cos-bucket \
  --access-key "$COS_AK" --secret-key "$COS_SK" \
  --peer "shardveil-v1 <PEER_PUB>" --mode balanced --max-mb-per-min 32

# 3. 混合流量代理（单端口自动支持 SOCKS5h 远端 DNS + HTTP/HTTPS CONNECT）
shardveil proxy-server ops --block-private                      # 远端出口节点
shardveil proxy-client ops --listen 127.0.0.1:10808             # 本机入口端口
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h 零本地 DNS 泄露
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS 代理

# 4. 固定目标 SSH 隧道 & 加密消息/文件
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
shardveil send ops "hello shardveil"
shardveil send ops --file ./secret.tar.gz && shardveil recv ops --out-dir ./received

# （可选扩展）追加第 2/3 家云厂商桶并切换 --mode resilient 开启多云横向分片与整云容灾：
# shardveil channel add-bucket ops --label r2 --provider r2 --endpoint "https://<ACCT>.r2.cloudflarestorage.com" --bucket edge-r2 ...
```

---

## 文档站与开发测试

- **在线双语文档站**：[简体中文](https://m9rco.github.io/shardveil/) · [English](https://m9rco.github.io/shardveil/en/)
  - [快速开始](https://m9rco.github.io/shardveil/guide/quickstart) · [隐蔽流量代理（SOCKS5/HTTP）](https://m9rco.github.io/shardveil/guide/traffic-proxy) · [模式与动态限速](https://m9rco.github.io/shardveil/guide/modes-and-rate-control) · [iOS / macOS 伴侣端](https://m9rco.github.io/shardveil/guide/apple-companion) · [Reed-Solomon 与多云扩展](https://m9rco.github.io/shardveil/guide/reed-solomon-multibucket) · [协议规范 v1](https://m9rco.github.io/shardveil/guide/protocol) · [可选自建 `shardveil-s3`](https://m9rco.github.io/shardveil/guide/s3-server)
- **本地验证**：`cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked && ./scripts/test-e2e.sh && ./scripts/test-apple-parity.sh`

## License

MIT © 2026 Marco

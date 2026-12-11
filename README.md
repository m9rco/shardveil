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

## 实测 Benchmark（单云 · 腾讯云 COS 私有桶 `ap-shanghai`）

> 🔒 **强烈建议使用云桶「私有读写（Private ACL）」**：ShardVeil 所有请求均使用标准 `AWS4-HMAC-SHA256` SigV4 签名，未授权公网访问直接返回 `HTTP 403 Forbidden`，与内层 `U5SV1 + AONT + 8真4诱饵` 形成云 IAM + 零知识双层防线。

以下为 `--release` 优化版本在**单云腾讯云 COS 私有桶（`ap-shanghai`，虚拟主机风格 + SigV4 + TLS Keep-Alive，默认自动清理过期分片，不可压缩随机载荷）**的实测数据（由 [`s3_bench`](crates/shardveil-core/examples/s3_bench.rs) 采集）：

### 1. 四档模式实测对比（`1 KiB` 不可压缩随机载荷 · 私有 COS 桶）

| 模式 (`--mode`) | 分片布局 (`K+P+D`) | 单片大小 | 诱饵掩护读 | Send P50 / Avg | Recv P50 / Avg | 单次总传输 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `8 + 0 + 4` (`12`) | `288 B` | 跳过 (`-33%`) | **363 ms** / 361 ms | **229 ms** / 247 ms | `3.4 KiB` | **流量代理（SOCKS5/HTTP）& SSH 隧道**、省流低延迟 |
| **`balanced`** *(默认)* | `8 + 0 + 4` (`12`) | `4,128 B` | 全量 (`12`) | **735 ms** / 738 ms | **489 ms** / 484 ms | `48.4 KiB` | 隐蔽、安全、成本与延迟最佳平衡 |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4,128 B` | 全量 (`16`) | **751 ms** / 745 ms | **579 ms** / 580 ms | `64.5 KiB` | 高丢包自愈 / **多云扩展整云宕机容灾** |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16,416 B` | 全量 (`12`) | **2,306 ms** / 2,230 ms | **1,726 ms** / 1,727 ms | `192.4 KiB` | 极致隐蔽、严苛流量分析与时序对抗 |

### 2. 载荷吞吐扩展与传输放大率（私有 COS 桶 · 不可压缩随机字节）

| 模式 | 明文载荷 | Send Avg | Recv Avg | 有效上行吞吐 | 有效下行吞吐 | 线缆放大率 |
| --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `1 KiB` | `355 ms` | `200 ms` | `2.8 KiB/s` | `5.0 KiB/s` | `3.38x` |
| **`turbo`** | `32 KiB` | `409 ms` | `219 ms` | `78.3 KiB/s` | `146.4 KiB/s` | `1.54x` |
| **`turbo`** | `256 KiB` | `569 ms` | `225 ms` | `450.1 KiB/s` | **`1.11 MiB/s`** | `1.50x` |
| **`turbo`** | `1 MiB` | `556 ms` | `256 ms` | **`1.80 MiB/s`** | **`3.91 MiB/s`** | **`1.50x`** |
| **`balanced`** | `32 KiB` | `721 ms` | `593 ms` | `44.4 KiB/s` | `54.0 KiB/s` | `1.54x` |
| **`balanced`** | `256 KiB` | `939 ms` | `494 ms` | `272.5 KiB/s` | `517.7 KiB/s` | `1.50x` |
| **`balanced`** | `1 MiB` | `861 ms` | `581 ms` | **`1.16 MiB/s`** | **`1.72 MiB/s`** | **`1.50x`** |

### 3. 对象数有界不膨胀实测（默认自动清理）& 微基准

> **桶内文件数量不会无限膨胀**：ShardVeil **默认开启过期分片自动清理**（可通过 `--keep-old-epochs` 关闭），每次 `.idex` 原子提交后自动通过 S3 批量 `DeleteObjects` 删除滑出历史窗口的旧分片；同时可在云桶配置 1 天生命周期规则作为兜底。

| 验证项（私有 COS `ap-shanghai` 实测） | 实测结果 | 说明 |
| --- | --- | --- |
| **匿名公网访问 `.idex`** | **`HTTP 403 Forbidden`** | 私有桶零暴露，仅 SigV4 持密方读写 |
| **`U5SV1` 单指针连发 4 轮** | **`13 → 13 → 13 → 13` 个对象** | **严格 `O(1)` 恒定**（12 分片 + 1 `.idex`），绝不膨胀 |
| **`SV5MP` 8 步滑窗连发 12 轮** | **`13 → 109 → 109 → 109` 个对象** | **严格封顶 `9 × 12 + 1 = 109`**（第 10 轮起自动回收旧片） |
| **空闲 `.idex` 条件轮询 (`304`)** | **P50 `48.4 ms` / P95 `58.2 ms`** | 响应体 **`0 B`**，长驻监听零下行流量费 |
| **本地 CPU 流水线（Apple Silicon）** | `1 KiB`: `0.70 / 0.50 ms`；`1 MiB`: **`58.3 / 72.0 MB/s`** | 本地加密+AONT+分片开销 `< 1 ms`，`RS(8+4)` 仍达 `48.5 / 67.6 MB/s` |
| **混合流量代理实测（COS `turbo`）** | `SOCKS5h` **`2.57 s`** / `HTTP CONNECT` **`2.93 s`** | 含建连+响应两轮双向 S3 往返；流式传输达 `1.80 / 3.91 MiB/s` |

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

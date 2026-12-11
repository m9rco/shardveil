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

- **默认单云公有桶点对点 + 弹性分片（零运维）**：内置 `cos` / `r2` / `aws` / `oss` / `b2` / `custom` 预设，**默认 `direct` 模式无需分片（`1+0+0`，最低延迟与请求费）**，并可随时通过 `--mode lite`（`2+0+1` 少量分片）或 `--real-shards K --rs-parity P --decoy-shards D` 自由调整分片数，最高扩展至 `8 真 4 诱饵` / `8+4+4 RS`。
- **可调安全栈 + 私有桶免加密选项**：默认开启 `U5SV1` 双层认证加密（`AES-256-GCM` 内嵌 `ChaCha20-Poly1305` + `Ed25519` + 临时 `X25519` + 可选 `PSK`）+ `AONT` + 混合字典 + 五魔术头原子指针 `.idex`（`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` 无锁 CAS）；在**私有读写桶（Private ACL）**中还可按需指定 `--no-encrypt`（`--encryption none`）跳过应用层加解密以获得零加密开销与明文可观测性（加密频道具备严格防降级保护，拒绝明文注入）。
- **隐蔽混合流量代理（SOCKS5 + HTTP/HTTPS）+ SSH 隧道**：`proxy-client` / `proxy-server` 单端口自动识别 **SOCKS5h（远端 DNS 零泄露）**、**HTTPS `CONNECT`** 与 **明文 HTTP 代理**，内置 20ms 多流合并、`--auth` 鉴权与 `--block-private` SSRF 出口防护。
- **动态 AIMD 速率与云费用护栏**：每桶独立 AIMD 自适应防限流（遇 `429`/`503` 自动半减退避）+ 60 秒滑动流量预算上限 + `304 Not Modified` 零流量空闲轮询。
- **高阶扩展（按需启用）**：支持**多云多桶横向分片（`KeyedSpread`）+ Reed-Solomon GF(2⁸) 容灾**（单云沦陷零泄露、整云宕机无损自愈），并可选附带自建零知识服务端 `shardveil-s3`。
- **多端 CLI + 跨平台桌面控制面板 + 原生 iOS / macOS 伴侣端**：CI 自动构建 8 个桌面/服务器目标平台（附带零依赖纯 Rust 桌面客户端 **`shardveil-desktop` / `shardveil ui`**，一键接管 Win/Mac/Linux 系统代理并离线生成 `ss://` 二维码，默认写入 Bash/Zsh/Fish/PowerShell 补全），并提供**零 FFI 纯 Swift + Apple `CryptoKit` 原生 iOS 17+ / macOS 14+ 伴侣端**（含 Serverless 代理出口、`CoreImage` 离线扫码与 `NEPacketTunnelProvider` 扩展骨架）。

---

## 实测 Benchmark（单云 · 腾讯云 COS 私有桶 `ap-shanghai`）

> 🔒 **推荐使用云桶「私有读写（Private ACL）」**：ShardVeil 所有请求均使用标准 `AWS4-HMAC-SHA256` SigV4 签名，未授权公网访问直接返回 `HTTP 403 Forbidden`。默认开启 `U5SV1` 端到端加密；若信任云桶私有 ACL + HTTPS，也可通过 `--no-encrypt` 关闭应用层加密，同时保留 BLAKE3 完整性校验与自动清理。

以下为 `--release` 优化版本在**单云腾讯云 COS 私有桶（`ap-shanghai`，虚拟主机风格 + SigV4 + TLS Keep-Alive，默认自动清理过期分片，不可压缩随机载荷）**的实测数据（由 [`s3_bench`](crates/shardveil-core/examples/s3_bench.rs) 采集）：

### 1. 全档分片与加密模式实测对比（`1 KiB` 不可压缩随机载荷 · 私有 COS 桶）

| 模式 / 配置 | 加密 | 分片 (`K+P+D`) | 单片大小 | Send P50 / Avg | Recv P50 / Avg | 单次总传输 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `none` | `1 + 0 + 0` (`1`) | `1,109 B` | **273 ms** / 264 ms | **143 ms** / 144 ms | **`1.1 KiB`** | **私有桶极速免加密**：零加解密、仅 2 次请求、明文可读 |
| **`direct`** *(默认)* | `u5sv1` | `1 + 0 + 0` (`1`) | `1,392 B` | **261 ms** / 291 ms | **134 ms** / 127 ms | **`1.4 KiB`** | **默认推荐**：无分片极低延迟/成本 + 完整端到端加密 |
| **`lite`** | `u5sv1` | `2 + 0 + 1` (`3`) | `736 B` | **306 ms** / 333 ms | **131 ms** / 134 ms | `2.2 KiB` | **少量分片**：轻量 AONT + 1 诱饵，请求数仅 `8+4` 的 1/4 |
| **`turbo`** | `u5sv1` | `8 + 0 + 4` (`12`) | `288 B` | **414 ms** / 385 ms | **215 ms** / 228 ms | `3.4 KiB` | 高速 `8+4` 分片（跳过诱饵 GET，省 33% 流量） |
| **`balanced`** | `u5sv1` | `8 + 0 + 4` (`12`) | `4,128 B` | **726 ms** / 750 ms | **513 ms** / 506 ms | `48.4 KiB` | 经典 `8+4` 隐蔽分片、4 KiB 填充 + 全诱饵掩护读 |
| **`resilient`** | `u5sv1` | `8 + 4 + 4` (`16`) | `4,128 B` | **767 ms** / 751 ms | **557 ms** / 558 ms | `64.5 KiB` | 高丢包自愈 / **多云扩展整云宕机容灾** |
| **`ghost`** | `u5sv1` | `8 + 0 + 4` (`12`) | `16,416 B` | **2,123 ms** / 2,112 ms | **1,794 ms** / 1,763 ms | `192.4 KiB` | 极致隐蔽、16 KiB 统一填充与强抖动对抗 |

> 分片数可任意定制：`--real-shards K`（`>= 1`）、`--rs-parity P`（`>= 0`）、`--decoy-shards D`（`>= 0`），接收端根据 `.idex` 自动适配，无需重启或重新配对。

### 2. 载荷吞吐扩展与传输放大率（私有 COS 桶 · 不可压缩随机字节）

| 配置 | 明文载荷 | Send Avg | Recv Avg | 有效上行吞吐 | 有效下行吞吐 | 线缆放大率 |
| --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `1 KiB` | `205 ms` | `125 ms` | `4.9 KiB/s` | `8.0 KiB/s` | **`1.08x`** |
| **`direct --no-encrypt`** | `256 KiB` | `414 ms` | `169 ms` | `618.0 KiB/s` | **`1.48 MiB/s`** | **`1.00x`** |
| **`direct --no-encrypt`** | `1 MiB` | `491 ms` | `365 ms` | **`2.04 MiB/s`** | **`2.74 MiB/s`** | **`1.00x`** |
| **`direct`** *(默认)* | `256 KiB` | `391 ms` | `170 ms` | `655.0 KiB/s` | **`1.47 MiB/s`** | **`1.00x`** |
| **`direct`** *(默认)* | `1 MiB` | `572 ms` | `246 ms` | **`1.75 MiB/s`** | **`4.06 MiB/s`** | **`1.00x`** |
| **`lite` (`2+0+1`)** | `1 MiB` | `512 ms` | `227 ms` | **`1.95 MiB/s`** | **`4.41 MiB/s`** | `1.50x` |
| **`turbo` (`8+0+4`)** | `1 MiB` | `599 ms` | `280 ms` | `1.67 MiB/s` | `3.57 MiB/s` | `1.50x` |
| **`balanced` (`8+0+4`)** | `1 MiB` | `853 ms` | `648 ms` | `1.17 MiB/s` | `1.54 MiB/s` | `1.50x` |

### 3. 对象数有界不膨胀实测（默认自动清理）& 微基准

> **桶内文件数量不会无限膨胀**：ShardVeil **默认开启过期分片自动清理**（可通过 `--keep-old-epochs` 关闭），每次 `.idex` 原子提交后自动通过 S3 批量 `DeleteObjects` 删除滑出历史窗口的旧分片；同时可在云桶配置 1 天生命周期规则作为兜底。

| 验证项（私有 COS `ap-shanghai` 实测） | 实测结果 | 说明 |
| --- | --- | --- |
| **匿名公网访问 `.idex`** | **`HTTP 403 Forbidden`** | 私有桶零暴露，仅 SigV4 持密方读写 |
| **`direct (1+0+0)` 单指针 / 8 步滑窗** | **`2` 个对象**（`U5SV1`） / 封顶 **`10`**（`SV5MP`） | 极简对象数，绝不膨胀 |
| **`lite (2+0+1)` 8 步滑窗连发 12 轮** | **`4 → 28 → 28 → 28` 个对象** | 严格封顶 `9 × 3 + 1 = 28` |
| **`8+0+4` 单指针 / 8 步滑窗连发 12 轮** | **`13`**（`U5SV1`） / 封顶 **`109`**（`SV5MP`） | 严格封顶 `9 × 12 + 1 = 109` |
| **空闲 `.idex` 条件轮询 (`304`)** | **P50 `50.1 ms` / P95 `58.1 ms`** | 响应体 **`0 B`**，长驻监听零下行流量费 |
| **本地 CPU 流水线（Apple Silicon `1 MiB`）** | `direct plain`: **`227 / 1,410 MB/s`**；`direct u5sv1`: `52.7 / 66.0 MB/s` | 免加密模式 `1 KiB` 仅 `0.05 / 0.03 ms` |
| **混合流量代理实测（私有 COS `direct`）** | 明文 `SOCKS5h` **`2.00 s`** / `CONNECT` **`2.17 s`**；加密 `2.44 s` / `2.35 s` | 对比 `8+4 turbo` 减少 83% S3 请求数，吞吐达 `2.04 / 4.06 MiB/s` |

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

# 2. 创建单云频道（默认 --mode direct 无分片 + U5SV1 端到端加密；私有桶可加 --no-encrypt）
shardveil channel add ops \
  --provider cos --region ap-shanghai --bucket your-private-cos-bucket \
  --access-key "$COS_AK" --secret-key "$COS_SK" \
  --peer "shardveil-v1 <PEER_PUB>"
# 按需自定义分片或私有桶免加密：
#   --mode lite                           # 少量分片 (2真1诱饵)
#   --real-shards 4 --decoy-shards 1      # 任意自定义分片数
#   --no-encrypt                          # 私有桶可选不加密（仅建议 Private ACL 桶）

# 3. 混合流量代理（单端口自动支持 SOCKS5h 远端 DNS + HTTP/HTTPS CONNECT）
shardveil proxy-server ops --block-private                      # 远端出口节点（自备主机）
shardveil proxy-client ops --listen 127.0.0.1:10808             # 本机入口端口
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h 零本地 DNS 泄露
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS 代理

# 3b. 免 VPS 无服务器出口（Cloudflare Workers Free Plan + R2 出口 1A/1B）与跨平台桌面客户端
# cd workers/shardveil-cf-exit && ./deploy.sh
# shardveil-desktop                                               # Win/Mac/Linux 桌面控制面板 (http://127.0.0.1:10888)
# shardveil proxy-client --cf-worker wss://<your-worker>/ws --worker-token "$TOKEN" --listen 127.0.0.1:10808
# shardveil ss-server --listen 127.0.0.1:8443 --ss-password "$SS_PASS" --block-private   # 可选：自建标准 SS-over-WS 出口 (Entry 1C)

# 4. 固定目标 SSH 隧道 & 消息/文件（支持单次 --mode / --real-shards 覆盖）
shardveil tunnel-server ops --target 127.0.0.1:22
shardveil tunnel-client ops --listen 127.0.0.1:10022
shardveil send ops "hello shardveil"
shardveil send ops "stealth drop" --mode balanced               # 单次切回 8真4诱饵隐蔽发送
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

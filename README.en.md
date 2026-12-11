<p align="center">
  <img src="assets/logo.png" width="156" height="156" alt="ShardVeil Veil-Octopus Mascot" />
</p>

<h1 align="center">ShardVeil</h1>

<p align="center">
  <strong>Zero-Knowledge End-to-End Covert Communication, Traffic Proxy &amp; SSH Tunnel over Cloud S3</strong><br />
  <code>U5SV1</code> Double-AEAD · <code>AONT</code> · <code>Codebook</code> · <code>8+4 Shards</code> · <code>5-Magic .idex</code> · <code>Mixed SOCKS5/HTTP Proxy</code>
</p>

<p align="center">
  <a href="README.md">简体中文</a> · <strong>English</strong> · <a href="https://m9rco.github.io/shardveil/">中文文档站</a> · <a href="https://m9rco.github.io/shardveil/en/">English Docs</a>
</p>

<p align="center">
  <a href="https://github.com/m9rco/shardveil/actions/workflows/ci.yml"><img src="https://github.com/m9rco/shardveil/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://m9rco.github.io/shardveil/en/"><img src="https://img.shields.io/badge/Docs-ZH%20%7C%20EN-06b6d4?logo=vitepress" alt="Docs" /></a>
  <a href="https://github.com/m9rco/shardveil/releases"><img src="https://img.shields.io/github/v/release/m9rco/shardveil?color=10b981" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20iOS%20%7C%20Linux%20%7C%20Windows-333333" alt="Platform" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT" />
</p>

---

**ShardVeil** extends the zero-knowledge peer-to-peer philosophy of [tmux-link](https://github.com/m9rco/tmux-link) and [Redlander](https://github.com/m9rco/redlander) down to **standard cloud S3 object storage** — **working out of the box with a single public cloud bucket** (Tencent Cloud COS, Cloudflare R2, AWS S3, Aliyun OSS, Backblaze B2) with **zero self-hosted servers**. **Multi-cloud horizontal sharding + Reed-Solomon HA** and the **self-hosted zero-knowledge `shardveil-s3` server** are built in as optional extensions whenever you need them.

> 🐙 **Mascot (Veil-Octopus)**: 8 tentacles represent **8 real shards**, 4 amber bubbles represent **4 decoy shards**, and the forehead veil & `.idex` diamond represent the hybrid codebook & atomic pointer.  
> 📖 **Full Bilingual Documentation**: **[English Docs](https://m9rco.github.io/shardveil/en/)** · **[中文文档站](https://m9rco.github.io/shardveil/)**

---

## Core Capabilities

- **Single-Cloud P2P + Adjustable Sharding (Zero Ops)**: Built-in `cos` / `r2` / `aws` / `oss` / `b2` / `custom` presets. **Defaults to `direct` (`1+0+0`, zero sharding)** for minimal latency and request count; scale up anytime to `--mode lite` (`2+0+1`), custom `--real-shards K --rs-parity P --decoy-shards D`, or full covert `8+4` / `8+4+4 RS`.
- **Tunable Cryptographic Stack + Private-Bucket Plaintext Option**: Defaults to `U5SV1` double-layer AEAD (`AES-256-GCM` inside `ChaCha20-Poly1305` + `Ed25519` + ephemeral `X25519` + optional `PSK`) + `AONT` + hybrid `Codebook` + five-magic-header `.idex` (`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` lock-free CAS). For **private-ACL buckets**, opt into `--no-encrypt` (`--encryption none`) to bypass application-layer encryption for zero crypto overhead (strict anti-downgrade guard prevents plaintext injection on encrypted channels).
- **Covert Mixed Traffic Proxy (SOCKS5 + HTTP/HTTPS) & SSH Tunnel**: `proxy-client` / `proxy-server` expose one unified local port (`127.0.0.1:10808`) auto-detecting **SOCKS5h (remote DNS, zero local DNS leak)**, **HTTPS `CONNECT`**, and **plain HTTP proxying**, with 20 ms multi-stream coalescing, `--auth`, and `--block-private` SSRF protection.
- **Dynamic AIMD Rate & Cost Guardrails**: Per-bucket AIMD anti-throttling (`429`/`503` halving) + 60-second byte budget cap + `304 Not Modified` zero-egress idle polling.
- **Optional Extensions**: Scale horizontally across **multiple cloud providers (`KeyedSpread`) + GF(2⁸) Reed-Solomon** to survive full cloud outages with zero single-cloud leakage, or deploy the optional self-hosted `shardveil-s3` server for air-gapped / ephemeral RAM-only relays.
- **Cross-Platform CLI, Desktop Client & Native iOS / macOS Companion**: Automated CI builds for 8 desktop/server targets (bundling the zero-C-dep pure-Rust **`shardveil-desktop` / `shardveil ui`** control panel with one-click Win/Mac/Linux system proxy toggle & offline `ss://` SVG QR export, plus default Bash/Zsh/Fish/PowerShell completions) and a **zero-FFI pure Swift + Apple `CryptoKit` native iOS 17+ & macOS 14+ app** (with Serverless Proxy UI, `CoreImage` QR export, live probe & `NEPacketTunnelProvider` skeleton).

---

## Real-World Benchmark (Single-Cloud · Private Tencent Cloud COS `ap-shanghai`)

> 🔒 **Private Buckets Recommended (Private ACL)**: Every ShardVeil request uses `AWS4-HMAC-SHA256` SigV4 signing; unauthenticated public access gets `HTTP 403 Forbidden`. E2E `U5SV1` encryption is on by default, and private buckets can optionally pass `--no-encrypt` for zero-crypto raw transport while preserving BLAKE3 integrity and auto-pruning.

Measured with `--release` on a **single private Tencent Cloud COS bucket (`ap-shanghai`, virtual-host-style, AWS SigV4, warm TLS keep-alive, default auto-pruning enabled, incompressible random payloads)** via [`s3_bench`](crates/shardveil-core/examples/s3_bench.rs):

### 1. Sharding & Encryption Mode Comparison (`1 KiB` incompressible payload · Private COS)

| Mode / Profile | Enc | Shards (`K+P+D`) | Per-Shard | Send P50 / Avg | Recv P50 / Avg | Total Wire | Best For |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `none` | `1 + 0 + 0` (`1`) | `1,109 B` | **273 ms** / 264 ms | **143 ms** / 144 ms | **`1.1 KiB`** | **Private-bucket plaintext**: zero crypto, 2 requests, inspectable |
| **`direct`** *(default)* | `u5sv1` | `1 + 0 + 0` (`1`) | `1,392 B` | **261 ms** / 291 ms | **134 ms** / 127 ms | **`1.4 KiB`** | **Default**: zero-sharding speed & low cost + full E2E encryption |
| **`lite`** | `u5sv1` | `2 + 0 + 1` (`3`) | `736 B` | **306 ms** / 333 ms | **131 ms** / 134 ms | `2.2 KiB` | **Minimal sharding**: AONT + 1 decoy at 1/4 the requests of `8+4` |
| **`turbo`** | `u5sv1` | `8 + 0 + 4` (`12`) | `288 B` | **414 ms** / 385 ms | **215 ms** / 228 ms | `3.4 KiB` | Fast `8+4` sharding (skip decoy GETs, -33% egress) |
| **`balanced`** | `u5sv1` | `8 + 0 + 4` (`12`) | `4,128 B` | **726 ms** / 750 ms | **513 ms** / 506 ms | `48.4 KiB` | Classic `8+4` covert sharding, 4 KiB padding + full decoy reads |
| **`resilient`** | `u5sv1` | `8 + 4 + 4` (`16`) | `4,128 B` | **767 ms** / 751 ms | **557 ms** / 558 ms | `64.5 KiB` | High loss healing / **multi-cloud outage extension** |
| **`ghost`** | `u5sv1` | `8 + 0 + 4` (`12`) | `16,416 B` | **2,123 ms** / 2,112 ms | **1,794 ms** / 1,763 ms | `192.4 KiB` | Maximum stealth, 16 KiB uniform padding & heavy jitter |

> Customize shard counts freely anytime via `--real-shards K` (`>= 1`), `--rs-parity P` (`>= 0`), and `--decoy-shards D` (`>= 0`) — receivers adapt automatically per commit from `.idex`.

### 2. Payload Scaling & Effective Throughput (Private COS · Incompressible Bytes)

| Profile | Payload | Send Avg | Recv Avg | Upload Rate | Download Rate | Wire Ratio |
| --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `1 KiB` | `205 ms` | `125 ms` | `4.9 KiB/s` | `8.0 KiB/s` | **`1.08x`** |
| **`direct --no-encrypt`** | `256 KiB` | `414 ms` | `169 ms` | `618.0 KiB/s` | **`1.48 MiB/s`** | **`1.00x`** |
| **`direct --no-encrypt`** | `1 MiB` | `491 ms` | `365 ms` | **`2.04 MiB/s`** | **`2.74 MiB/s`** | **`1.00x`** |
| **`direct`** *(default)* | `256 KiB` | `391 ms` | `170 ms` | `655.0 KiB/s` | **`1.47 MiB/s`** | **`1.00x`** |
| **`direct`** *(default)* | `1 MiB` | `572 ms` | `246 ms` | **`1.75 MiB/s`** | **`4.06 MiB/s`** | **`1.00x`** |
| **`lite` (`2+0+1`)** | `1 MiB` | `512 ms` | `227 ms` | **`1.95 MiB/s`** | **`4.41 MiB/s`** | `1.50x` |
| **`turbo` (`8+0+4`)** | `1 MiB` | `599 ms` | `280 ms` | `1.67 MiB/s` | `3.57 MiB/s` | `1.50x` |
| **`balanced` (`8+0+4`)** | `1 MiB` | `853 ms` | `648 ms` | `1.17 MiB/s` | `1.54 MiB/s` | `1.50x` |

### 3. Bounded Bucket Object Count (Auto-Pruning by Default) & Micro-Benchmarks

> **Objects never grow unbounded**: ShardVeil **auto-prunes expired shard epochs by default** (disable with `--keep-old-epochs`) via S3 batch `DeleteObjects` right after each `.idex` commit (with automatic per-object fallback), optionally paired with a cloud bucket lifecycle rule as a safety net.

| Live Verification (Private COS `ap-shanghai`) | Measured Result | Notes |
| --- | --- | --- |
| **Anonymous public `GET .idex`** | **`HTTP 403 Forbidden`** | Private bucket blocks all public reads; SigV4 only |
| **`direct (1+0+0)` single / 8-ring** | **`2` objects** (`U5SV1`) / capped at **`10`** (`SV5MP`) | Strict `O(1)` minimal footprint |
| **`lite (2+0+1)` 8-ring (12 commits)** | **`4 → 28 → 28 → 28` objects** | Strictly capped at `9 × 3 + 1 = 28` |
| **`8+0+4` single / 8-ring (12 commits)** | **`13`** (`U5SV1`) / capped at **`109`** (`SV5MP`) | Strictly capped at `9 × 12 + 1 = 109` |
| **Idle `.idex` poll (`304 Not Modified`)** | **P50 `50.1 ms` / P95 `58.1 ms`** | **`0 B`** response body — virtually zero idle egress cost |
| **Local CPU Pipeline (Apple Silicon `1 MiB`)** | `direct plain`: **`227 / 1,410 MB/s`**; `direct u5sv1`: `52.7 / 66.0 MB/s` | Plaintext `1 KiB` takes just `0.05 / 0.03 ms` |
| **Live Mixed Traffic Proxy (Private COS `direct`)** | Plain `SOCKS5h` **`2.00 s`** / `CONNECT` **`2.17 s`**; Enc `2.44 s` / `2.35 s` | 83% fewer S3 requests than `8+4 turbo`; streaming up to `2.04 / 4.06 MiB/s` |

<details>
<summary>Reproduce this benchmark on your own S3 / COS / R2 bucket</summary>

```sh
SHARDVEIL_BENCH_PROVIDER=cos \
SHARDVEIL_BENCH_REGION=ap-guangzhou \
SHARDVEIL_BENCH_BUCKET=your-bucket \
SHARDVEIL_BENCH_ACCESS_KEY="$COS_AK" \
SHARDVEIL_BENCH_SECRET_KEY="$COS_SK" \
cargo run --release -p shardveil-core --example s3_bench
# Automatically cleans up all temporary benchmark objects upon completion.
```

</details>

---

## One-Line Install (Client-Only Default + Auto Shell Completions)

**macOS / Linux**:
```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
```

**Windows PowerShell**:
```powershell
irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex
```

> Optional add-on: pass `--role both` (Windows: `-Role both`) to also install the self-hosted `shardveil-s3` server, or `--libc musl` on Linux for static zero-glibc binaries.

---

## 30-Second Single-Cloud Quick Start (Tencent Cloud COS Example)

```sh
# 1. Initialize Ed25519 + X25519 identities on both peers
shardveil init

# 2. Pair via a single cloud bucket (defaults to --mode direct 1+0+0 + U5SV1 E2E encryption; add --no-encrypt on private buckets)
shardveil channel add ops \
  --provider cos --region ap-shanghai --bucket your-private-cos-bucket \
  --access-key "$COS_AK" --secret-key "$COS_SK" \
  --peer "shardveil-v1 <PEER_PUB>"
# Optional tuning:
#   --mode lite                           # Minimal sharding (2 real + 1 decoy)
#   --real-shards 4 --decoy-shards 1      # Custom shard counts
#   --no-encrypt                          # Plaintext mode (private-ACL buckets only)

# 3. Covert Mixed Traffic Proxy (SOCKS5h Remote DNS + HTTP/HTTPS CONNECT on one port)
shardveil proxy-server ops --block-private                      # Remote exit host (self-hosted exit)
shardveil proxy-client ops --listen 127.0.0.1:10808             # Local mixed port
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h (zero DNS leak)
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS proxy

# 3b. Serverless Exit (Cloudflare Workers Free Plan + R2) & Cross-Platform Desktop Client
# cd workers/shardveil-cf-exit && ./deploy.sh
# shardveil-desktop                                               # Win/Mac/Linux Desktop UI (http://127.0.0.1:10888)
# shardveil proxy-client --cf-worker wss://<your-worker>/ws --worker-token "$TOKEN" --listen 127.0.0.1:10808
# shardveil ss-server --listen 127.0.0.1:8443 --ss-password "$SS_PASS" --block-private   # Optional self-hosted SS-over-WS exit (Entry 1C)

# 4. Fixed-Target SSH Tunnel & Messaging / File Drop (override --mode / --real-shards per command)
shardveil tunnel-server ops --target 127.0.0.1:22
shardveil tunnel-client ops --listen 127.0.0.1:10022
shardveil send ops "hello shardveil"
shardveil send ops "stealth drop" --mode balanced               # One-off 8+4 covert sharding
shardveil send ops --file ./secret.tar.gz && shardveil recv ops --out-dir ./received

# (Optional multi-cloud extension) Attach bucket #2/#3 and switch to --mode resilient:
# shardveil channel add-bucket ops --label r2 --provider r2 --endpoint "https://<ACCT>.r2.cloudflarestorage.com" --bucket edge-r2 ...
```

---

## Documentation & Local Verification

- **Bilingual Docs**: [English](https://m9rco.github.io/shardveil/en/) · [简体中文](https://m9rco.github.io/shardveil/)
  - [Quick Start](https://m9rco.github.io/shardveil/en/guide/quickstart) · [Covert Traffic Proxy (SOCKS5/HTTP)](https://m9rco.github.io/shardveil/en/guide/traffic-proxy) · [Modes & Dynamic AIMD](https://m9rco.github.io/shardveil/en/guide/modes-and-rate-control) · [iOS / macOS Companion](https://m9rco.github.io/shardveil/en/guide/apple-companion) · [Multi-Cloud & RS Extension](https://m9rco.github.io/shardveil/en/guide/reed-solomon-multibucket) · [Protocol Spec v1](https://m9rco.github.io/shardveil/en/guide/protocol) · [Optional Self-Hosted S3](https://m9rco.github.io/shardveil/en/guide/s3-server)
- **Full local test suite**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked && ./scripts/test-e2e.sh && ./scripts/test-apple-parity.sh`

## License

MIT © 2026 Marco

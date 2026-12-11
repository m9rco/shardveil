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

- **Single-Cloud P2P by Default (Zero Ops)**: Built-in `cos` / `r2` / `aws` / `oss` / `b2` / `custom` presets turn any single S3-compatible bucket into a complete covert messaging, file transfer, traffic proxy, and SSH tunnel relay.
- **Defense-in-Depth Cryptographic Stack**: `U5SV1` double-layer AEAD (`AES-256-GCM` inside `ChaCha20-Poly1305` + `Ed25519` + ephemeral `X25519` + optional `PSK`) → `AONT` (BLAKE3 XOF, defeating MITM partial capture) → Built-in/custom hybrid assembly `Codebook` (16 bijective S-box pages + benign S3 keys) → Stripe interleaving + **8 real / 4 decoy** `(N-1)` shards → **Five-magic-header `.idex` atomic pointer** (`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` lock-free CAS).
- **Covert Mixed Traffic Proxy (SOCKS5 + HTTP/HTTPS) & SSH Tunnel**: `proxy-client` / `proxy-server` expose one unified local port (`127.0.0.1:10808`) auto-detecting **SOCKS5h (remote DNS, zero local DNS leak)**, **HTTPS `CONNECT`**, and **plain HTTP proxying**, with 20 ms multi-stream coalescing, `--auth`, and `--block-private` SSRF protection.
- **Dynamic AIMD Rate & Cost Guardrails**: Per-bucket AIMD anti-throttling (`429`/`503` halving) + 60-second byte budget cap + `304 Not Modified` zero-egress idle polling.
- **Optional Extensions**: Scale horizontally across **multiple cloud providers (`KeyedSpread`) + GF(2⁸) Reed-Solomon** to survive full cloud outages with zero single-cloud leakage, or deploy the optional self-hosted `shardveil-s3` server for air-gapped / ephemeral RAM-only relays.
- **Cross-Platform CLI + Native iOS / macOS Companion**: Automated CI builds for 8 CLI targets (default Bash/Zsh/Fish/PowerShell completions) plus a **zero-FFI pure Swift + Apple `CryptoKit` native iOS 17+ & macOS 14+ app** (`apple/`).

---

## Real-World Benchmark (Single-Cloud · Tencent Cloud COS `ap-guangzhou`)

Measured with `--release` on a **single Tencent Cloud COS bucket (`ap-guangzhou`, virtual-host-style, AWS SigV4, warm TLS keep-alive, incompressible random payloads)** via [`s3_bench`](crates/shardveil-core/examples/s3_bench.rs):

### 1. Operation Mode Comparison (`1 KiB` incompressible payload · Single-Cloud COS)

| Mode (`--mode`) | Shards (`K+P+D`) | Per-Shard | Decoy Reads | Send P50 / Avg | Recv P50 / Avg | Total Wire | Best For |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `8 + 0 + 4` (`12`) | `288 B` | Skip (`-33%`) | **489 ms** / 602 ms | **302 ms** / 304 ms | `3.4 KiB` | **Traffic Proxy (SOCKS5/HTTP) & SSH tunnels** |
| **`balanced`** *(default)* | `8 + 0 + 4` (`12`) | `4,128 B` | Full (`12`) | **781 ms** / 775 ms | **607 ms** / 610 ms | `48.4 KiB` | Everyday stealth, safety & latency balance |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4,128 B` | Full (`16`) | **911 ms** / 892 ms | **678 ms** / 688 ms | `64.5 KiB` | High loss healing / **multi-cloud outage extension** |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16,416 B` | Full (`12`) | **2,338 ms** / 2,334 ms | **1,882 ms** / 1,874 ms | `192.4 KiB` | Maximum stealth & traffic-analysis resistance |

### 2. Payload Scaling & Effective Throughput (Single-Cloud COS · Incompressible Bytes)

| Mode | Payload | Send Avg | Recv Avg | Upload Rate | Download Rate | Wire Ratio |
| --- | --- | --- | --- | --- | --- | --- |
| **`turbo`** | `1 KiB` | `433 ms` | `294 ms` | `2.3 KiB/s` | `3.4 KiB/s` | `3.38x` |
| **`turbo`** | `32 KiB` | `498 ms` | `317 ms` | `64.3 KiB/s` | `101.1 KiB/s` | `1.54x` |
| **`turbo`** | `256 KiB` | `544 ms` | `344 ms` | `470.9 KiB/s` | `744.4 KiB/s` | `1.50x` |
| **`turbo`** | `1 MiB` | `686 ms` | `421 ms` | **`1.46 MiB/s`** | **`2.37 MiB/s`** | **`1.50x`** |
| **`balanced`** | `32 KiB` | `786 ms` | `616 ms` | `40.7 KiB/s` | `51.9 KiB/s` | `1.54x` |
| **`balanced`** | `256 KiB` | `825 ms` | `588 ms` | `310.2 KiB/s` | `435.5 KiB/s` | `1.50x` |
| **`balanced`** | `1 MiB` | `980 ms` | `673 ms` | **`1.02 MiB/s`** | **`1.49 MiB/s`** | **`1.50x`** |

### 3. Key Micro-Benchmarks

- **Local CPU Pipeline (Apple Silicon `--release`)**: `1 KiB` seal+shard **`0.63 ms`** / open **`0.46 ms`**; `1 MiB` **`58.7 MB/s`** seal / **`73.0 MB/s`** open (`RS 8+4+4`: **`48.5 / 67.7 MB/s`**) — crypto is `< 1 ms` per message.
- **Zero-Egress Idle `.idex` Poll (`If-None-Match` → `304 Not Modified`)**: **P50 `73.5 ms` / P95 `84.2 ms`** with **`0 B`** response body.
- **Wire Amplification**: Converges to the exact **`1.50x`** theoretical `12/8` ratio at `>= 32 KiB` (even lower on compressible text/JSON via RFC 1951 DEFLATE).
- **Live Mixed Traffic Proxy over COS (`turbo`)**: End-to-end `SOCKS5h` / `HTTP CONNECT` connection + HTTP response round-trip **`~3.3–3.4 s`** (two directional S3 commits for `OPEN`/`ACK` + `DATA`), while active streams sustain bulk throughput up to `1.46 / 2.37 MiB/s`.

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

# 2. Pair via a single public cloud bucket (also supports --provider r2 / aws / oss / b2)
shardveil channel add ops \
  --provider cos --region ap-guangzhou --bucket your-cos-bucket \
  --access-key "$COS_AK" --secret-key "$COS_SK" \
  --peer "shardveil-v1 <PEER_PUB>" --mode balanced --max-mb-per-min 32

# 3. Covert Mixed Traffic Proxy (SOCKS5h Remote DNS + HTTP/HTTPS CONNECT on one port)
shardveil proxy-server ops --block-private                      # Remote exit host
shardveil proxy-client ops --listen 127.0.0.1:10808             # Local mixed port
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h (zero DNS leak)
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS proxy

# 4. Fixed-Target SSH Tunnel & Encrypted Messaging / File Drop
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
shardveil send ops "hello shardveil"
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

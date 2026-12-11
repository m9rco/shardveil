<p align="center">
  <img src="assets/logo.png" width="156" height="156" alt="ShardVeil Veil-Octopus Mascot" />
</p>

<h1 align="center">ShardVeil</h1>

<p align="center">
  <strong>Zero-Knowledge End-to-End Covert Communication, Traffic Proxy &amp; SSH Tunnel over Multi-Cloud S3</strong><br />
  <code>U5SV1</code> Double-AEAD · <code>AONT</code> · <code>Codebook</code> · <code>8+4 Shards</code> · <code>RS(K+P)</code> · <code>5-Magic .idex</code> · <code>Mixed SOCKS5/HTTP Proxy</code>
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

**ShardVeil** extends the zero-knowledge peer-to-peer philosophy of [tmux-link](https://github.com/m9rco/tmux-link) and [Redlander](https://github.com/m9rco/redlander) down to **standard S3 object storage** — **no self-hosted server required by default**. Peers communicate, proxy web/CLI traffic, and tunnel SSH directly over **public cloud S3 buckets** (Cloudflare R2, AWS S3, Aliyun OSS, Tencent COS, Backblaze B2); an optional zero-knowledge S3 server (`shardveil-s3`) is bundled strictly as an add-on for offline, air-gapped, or ephemeral RAM-only relays.

> 🐙 **Mascot (Veil-Octopus)**: 8 tentacles represent **8 real shards**, 4 amber bubbles represent **4 decoy shards**, and the forehead veil & `.idex` diamond represent the hybrid codebook & atomic pointer.  
> 📖 **Full Bilingual Documentation**: **[English Docs](https://m9rco.github.io/shardveil/en/)** · **[中文文档站](https://m9rco.github.io/shardveil/)**

---

## Core Capabilities

- **Public-Cloud Multi-Bucket P2P by Default**: Built-in `r2` / `aws` / `oss` / `cos` / `b2` / `custom` presets spread coded & decoy shards horizontally across independent cloud providers via `KeyedSpread` — **zero single-cloud plaintext exposure**.
- **Covert Mixed Traffic Proxy (SOCKS5 + HTTP/HTTPS) & SSH Tunnel**: `proxy-client` / `proxy-server` expose a single mixed local port (default `127.0.0.1:10808`) that auto-detects **SOCKS5 (RFC 1928/1929)**, **HTTP/HTTPS `CONNECT`**, and **plain HTTP proxying**, with remote DNS resolution (zero local DNS leak), 20 ms multi-stream coalescing, optional `--auth user:pass`, and exit SSRF/host policies (`--block-private`, `--allow-host`, `--deny-host`). Static TCP forwarding (`tunnel-server`/`tunnel-client`) handles fixed ports like SSH.
- **Defense-in-Depth Cryptographic Stack**: `U5SV1` double-layer AEAD (`AES-256-GCM` inside `ChaCha20-Poly1305` + `Ed25519` + ephemeral `X25519` + optional `PSK`) → `AONT` (BLAKE3 XOF, defeating MITM partial capture) → Built-in/custom hybrid assembly `Codebook` (16 bijective S-box pages + benign S3 keys) → Stripe interleaving + **8 real / 4 decoy** `(N-1)` shards → **Five-magic-header `.idex` atomic pointer** (`U5SV1` / `IDEX1` / `IDX5A` / `SV5MP` / `U5S2C` lock-free CAS).
- **Optional GF(2⁸) Reed-Solomon HA & Dynamic AIMD Cost Guard**: `--mode resilient` heals a complete cloud provider outage losslessly; independent per-bucket AIMD pacing + 60-second byte budget caps + `304 Not Modified` idle polling protect against throttling and surprise cloud bills.
- **Cross-Platform CLI + Native iOS / macOS Companion**: Automated CI builds for 8 desktop/server targets (with default Bash/Zsh/Fish/PowerShell completions) plus a **zero-FFI pure Swift + Apple `CryptoKit` native iOS 17+ & macOS 14+ app** (`apple/`) verified byte-for-byte against Rust.

---

## Security vs. Performance Modes (`--mode`)

| Mode | Shards (`K+P+D`) | Min Quantum | Concurrency | Decoy Reads | Dynamic AIMD | 60s Cost Cap | Ideal Use Case |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | Full (`12`) | `1..8 req/s` | `8 MiB/min` | Maximum stealth & anti-traffic-analysis |
| **`balanced`** *(default)* | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | Full (`12`) | `2..32 req/s` | `32 MiB/min` | Everyday stealth, safety & latency balance |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | Full (`16`) | `2..40 req/s` | `64 MiB/min` | **3-cloud HA** surviving full cloud outage |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | Skip (`-33%`) | `4..96 req/s` | `128 MiB/min` | **Traffic Proxy (SOCKS5/HTTP) & SSH tunnels** |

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

## 30-Second Multi-Cloud Quick Start

```sh
# 1. Initialize Ed25519 + X25519 identities on both peers
shardveil init

# 2. Pair via Cloudflare R2 (zero egress) + optional AWS S3 / Aliyun OSS buckets
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <PEER_PUB>" --mode resilient --max-mb-per-min 32

shardveil channel add-bucket ops --label aws-us --provider aws --region us-east-1 \
  --bucket edge-aws --access-key "$AWS_AK" --secret-key "$AWS_SK"
shardveil channel add-bucket ops --label oss-hk --provider oss --region cn-hongkong \
  --bucket edge-oss --access-key "$OSS_AK" --secret-key "$OSS_SK"

# 3. Covert Mixed Traffic Proxy (SOCKS5h Remote DNS + HTTP/HTTPS CONNECT on one port)
shardveil proxy-server ops --block-private                      # Remote exit host
shardveil proxy-client ops --listen 127.0.0.1:10808             # Local mixed port
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me      # SOCKS5h (zero DNS leak)
curl -x http://127.0.0.1:10808 https://ifconfig.me              # HTTP/HTTPS proxy

# 4. Fixed-Target SSH Tunnel & Encrypted Messaging / File Drop
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
shardveil send ops "hello multi-cloud shardveil"
shardveil send ops --file ./secret.tar.gz && shardveil recv ops --out-dir ./received
```

---

## Documentation & Local Verification

- **Bilingual Docs**: [English](https://m9rco.github.io/shardveil/en/) · [简体中文](https://m9rco.github.io/shardveil/)
  - [Quick Start](https://m9rco.github.io/shardveil/en/guide/quickstart) · [Covert Traffic Proxy (SOCKS5/HTTP)](https://m9rco.github.io/shardveil/en/guide/traffic-proxy) · [Modes & Dynamic AIMD](https://m9rco.github.io/shardveil/en/guide/modes-and-rate-control) · [iOS / macOS Companion](https://m9rco.github.io/shardveil/en/guide/apple-companion) · [Reed-Solomon & Multi-Cloud](https://m9rco.github.io/shardveil/en/guide/reed-solomon-multibucket) · [Protocol Spec v1](https://m9rco.github.io/shardveil/en/guide/protocol) · [Optional Self-Hosted S3](https://m9rco.github.io/shardveil/en/guide/s3-server)
- **Full local test suite**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked && ./scripts/test-e2e.sh && ./scripts/test-apple-parity.sh`

## License

MIT © 2026 Marco

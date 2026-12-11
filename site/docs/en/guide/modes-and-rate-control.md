---
title: "Modes, Dynamic AIMD & Cost Guard"
description: "ghost / balanced / resilient / turbo security-vs-performance trade-offs, AIMD pacing & 60s byte budgets"
---
# Operation Modes, Adjustable Sharding, Private-Bucket Plaintext & Dynamic AIMD Rate Control

Cloud S3 relays balance three competing dimensions: **stealth & security**, **latency & throughput**, and **cloud request/egress cost**. ShardVeil provides **six operation modes (`--mode`)**, **freely adjustable shard counts (`--real-shards` / `--rs-parity` / `--decoy-shards`)**, an **optional private-bucket plaintext mode (`--no-encrypt`)**, and an independent per-bucket **Dynamic AIMD Rate & 60-Second Byte Budget Controller**.

---

## 1. Mode Comparison Matrix (`shardveil modes`)

| Mode (`--mode`) | Geometry (`K+P+D`) | Min Quantum | Concurrency | Max Objects (`U5SV1`/`SV5MP`) | Dynamic AIMD RPS | 60s Byte Budget | Best For |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`direct`** *(default)* | `1 + 0 + 0` (`1`) | `0 B` | `6` | `2` / `10` | `4..96 req/s` | `128 MiB/min` | **Default**: zero sharding, lowest latency & S3 requests, ideal for proxies & SSH tunnels (optional `--no-encrypt` on private buckets) |
| **`lite`** | `2 + 0 + 1` (`3`) | `256 B` | `6` | `4` / `28` | `4..96 req/s` | `128 MiB/min` | **Minimal sharding**: AONT + 1 decoy at 1/4 the HTTP requests of `8+4` |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | `13` / `109` | `4..96 req/s` | `128 MiB/min` | Fast `8+4` sharding (256 B quantum, skips decoy GETs) |
| **`balanced`** | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | `13` / `109` | `2..32 req/s` | `32 MiB/min` | Classic `8+4` covert sharding, 4 KiB padding + full decoy reads |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | `17` / `145` | `2..40 req/s` | `64 MiB/min` | **3-cloud HA** surviving total loss of any cloud provider |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | `13` / `109` | `1..8 req/s` | `8 MiB/min` | **Maximum stealth** against strict traffic analysis |

### Custom Shard Counts & Private-Bucket Plaintext (`--no-encrypt`)

- **Adjustable sharding**: Override `--real-shards K` (`>= 1`, where `1` means no sharding), `--rs-parity P` (`>= 0`), and `--decoy-shards D` (`>= 0`) on `channel add` or per-command `send`. Receivers read each epoch's geometry directly from `.idex` and adapt automatically without re-pairing.
- **Optional plaintext for private buckets (`--no-encrypt` / `--encryption none`)**: On buckets protected by a cloud **Private ACL (`HTTP 403` to anonymous callers)** + HTTPS + AWS SigV4, you may opt out of application-layer encryption on both peers to skip double-AEAD, AONT, codebook S-box mixing, and `.idex` AEAD — reaching `> 1.4 GB/s` local throughput and `1.00x` wire ratio with human-inspectable `.idex` JSON while keeping BLAKE3 integrity verification.
- **Strict anti-downgrade guard**: Encrypted channels (`--encryption u5sv1`, the default) **hard-reject** any plaintext `.idex` (`FLAG_IDEX_PLAINTEXT`) or `suite=0x00` payload.

---

## 2. Dynamic AIMD Rate Controller & Cloud Cost Guardrails

Each configured S3 bucket runs its own independent `DynamicRateController`:

1. **Additive Increase (Healthy Low-RTT)**: On every healthy `2xx`/`304`/`404` response below `rtt_high_watermark_ms`, request rate probes upward by `+aimd_add_rps` up to `max_rps`.
2. **Multiplicative Decrease (Throttling `429` / `503 SlowDown`)**: Immediately multiplies rate by `0.5` (floored at `min_rps`), honors `Retry-After` cooldowns, and automatically retries with exponential backoff.
3. **Proactive RTT Backoff**: Gently reduces rate (`×0.85`) when RTT spikes above the high watermark — avoiding hard cloud throttling before it hits.
4. **60-Second Sliding Byte Budget (`--max-mb-per-min`)**: Tracks combined PUT + GET bytes across a rolling 60-second window and smoothly paces new requests when approaching the ceiling, preventing surprise egress bills.
5. **Zero-Egress Idle Polling (`304 Not Modified`)**: `watch`, `proxy-server`, and `tunnel-server` send `If-None-Match: <last_etag>` on `.idex` polls with adaptive exponential idle backoff so idle channels consume almost zero bandwidth.

### Channel-Level & Per-Command Overrides

```sh
# Pin channel defaults with a strict 16 MiB/min cloud cost cap
shardveil channel add ops --provider r2 --endpoint "https://<ACCT>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 ..." --mode balanced --max-mb-per-min 16 --max-rps 20

# Override mode for a single high-stealth drop
shardveil send ops "sensitive drop" --mode ghost

# Run traffic proxy in turbo mode
shardveil proxy-client ops --listen 127.0.0.1:10808 --mode turbo
```

---

## 3. Real-World Cloud Benchmark (Single-Cloud · Private Tencent Cloud COS `ap-shanghai`)

Measured in `--release` mode against a **single private Tencent Cloud COS bucket (`ap-shanghai`, anonymous `GET` returns `HTTP 403`, virtual-host-style, AWS SigV4, warm TLS keep-alive, default auto-pruning enabled, incompressible random payloads)** using `crates/shardveil-core/examples/s3_bench.rs`:

### Mode & Encryption Comparison (`1 KiB` incompressible payload)

| Profile | Enc | Shards | Per-Shard | Send P50 / Avg | Recv P50 / Avg | Total Wire |
| --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `none` | `1+0+0` | `1,109 B` | **273 ms** / 264 ms | **143 ms** / 144 ms | **`1.1 KiB`** |
| **`direct`** *(default)* | `u5sv1` | `1+0+0` | `1,392 B` | **261 ms** / 291 ms | **134 ms** / 127 ms | **`1.4 KiB`** |
| **`lite`** | `u5sv1` | `2+0+1` | `736 B` | **306 ms** / 333 ms | **131 ms** / 134 ms | `2.2 KiB` |
| **`turbo`** | `u5sv1` | `8+0+4` | `288 B` | **414 ms** / 385 ms | **215 ms** / 228 ms | `3.4 KiB` |
| **`balanced`** | `u5sv1` | `8+0+4` | `4,128 B` | **726 ms** / 750 ms | **513 ms** / 506 ms | `48.4 KiB` |
| **`resilient`** | `u5sv1` | `8+4+4` | `4,128 B` | **767 ms** / 751 ms | **557 ms** / 558 ms | `64.5 KiB` |
| **`ghost`** | `u5sv1` | `8+0+4` | `16,416 B` | **2,123 ms** / 2,112 ms | **1,794 ms** / 1,763 ms | `192.4 KiB` |

### Payload Scaling & Bounded Object Count Proof (Private COS)

| Profile | Payload | Send Avg | Recv Avg | Upload Rate | Download Rate | Wire Ratio |
| --- | --- | --- | --- | --- | --- | --- |
| `direct --no-encrypt` | `256 KiB` | `414 ms` | `169 ms` | `618.0 KiB/s` | **`1.48 MiB/s`** | **`1.00x`** |
| `direct --no-encrypt` | `1 MiB` | `491 ms` | `365 ms` | **`2.04 MiB/s`** | **`2.74 MiB/s`** | **`1.00x`** |
| `direct` *(default)* | `1 MiB` | `572 ms` | `246 ms` | **`1.75 MiB/s`** | **`4.06 MiB/s`** | **`1.00x`** |
| `lite` (`2+0+1`) | `1 MiB` | `512 ms` | `227 ms` | **`1.95 MiB/s`** | **`4.41 MiB/s`** | `1.50x` |
| `turbo` (`8+0+4`) | `1 MiB` | `599 ms` | `280 ms` | `1.67 MiB/s` | `3.57 MiB/s` | `1.50x` |
| `balanced` (`8+0+4`) | `1 MiB` | `853 ms` | `648 ms` | `1.17 MiB/s` | `1.54 MiB/s` | `1.50x` |

- **Strict Bounded Object Count (Auto-Pruning Enabled by Default)**:
  - `direct (1+0+0)`: constant **`2`** objects (`U5SV1` single-pointer) / capped at **`10`** objects (`SV5MP` 8-epoch ring).
  - `lite (2+0+1)`: capped at **`28`** objects (`SV5MP` 8-epoch ring, `9 × 3 + 1`).
  - `8+0+4`: constant **`13`** objects (`U5SV1`) / capped at **`109`** objects (`SV5MP`, `9 × 12 + 1`).
- **Private Bucket Verification**: Unauthenticated `GET .idex` returns **`HTTP 403 Forbidden`**.
- **Idle `304 Not Modified` Poll**: **P50 `50.1 ms` / P95 `58.1 ms`** (`0 B` response body).
- **Mixed Traffic Proxy over Private COS (`direct`)**: Plaintext `SOCKS5h` **`2.00 s`** / `HTTP CONNECT` **`2.17 s`**; encrypted `SOCKS5h` **`2.44 s`** / `HTTP CONNECT` **`2.35 s`**.

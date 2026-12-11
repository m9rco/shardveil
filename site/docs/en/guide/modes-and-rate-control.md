---
title: "Modes, Dynamic AIMD & Cost Guard"
description: "ghost / balanced / resilient / turbo security-vs-performance trade-offs, AIMD pacing & 60s byte budgets"
---
# Operation Modes, Dynamic AIMD Rate Control & Cloud Cost Guardrails

Covert S3 communication balances three competing dimensions: **stealth & security**, **latency & throughput**, and **public cloud billing cost**. ShardVeil exposes four explicit operation modes (`--mode`) alongside an independent per-bucket **Dynamic AIMD Rate & 60-Second Byte Budget Controller**.

---

## 1. Mode Comparison Matrix (`shardveil modes`)

| Mode (`--mode`) | Geometry (`K+P+D`) | Min Shard Quantum | Concurrency | Shard Jitter | Decoy Cover Reads | Dynamic AIMD RPS | 60s Byte Budget | Best For |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | `80..260 ms` | Full (`12`) | `1..8 req/s` | `8 MiB/min` | **Maximum stealth** against strict traffic analysis |
| **`balanced`** *(default)* | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | `15..65 ms` | Full (`12`) | `2..32 req/s` | `32 MiB/min` | Everyday stealth, security, cost & latency balance |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | `10..50 ms` | Full (`16`) | `2..40 req/s` | `64 MiB/min` | **3-cloud HA** surviving total loss of any cloud provider |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | `0..10 ms` | Skipped (`-33%`) | `4..96 req/s` | `128 MiB/min` | **Traffic Proxy (SOCKS5/HTTP) & SSH tunnels**, minimal egress |

### How to Choose

- **Stealth over cost/latency**: Use `ghost` or `balanced`. Uniform `16 KiB` / `4 KiB` quanta erase message length fingerprints, and full decoy cover reads prevent S3 access logs from distinguishing real slots from decoy slots.
- **Multi-cloud resilience**: Use `resilient` across 3 independent cloud providers (e.g., Cloudflare R2 + AWS S3 + Aliyun OSS). Adding 4 Reed-Solomon parity shards guarantees zero data loss if an entire cloud goes offline while keeping every cloud strictly below the `K = 8` AONT threshold.
- **Interactive Proxy & SSH Tunnels**: Use `turbo`. Dropping `min_shard_quantum` to `256 B` cuts padding overhead by >90% on small interactive frames and skipping decoy GETs saves another 33% egress bandwidth.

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

## 3. Real-World Cloud Benchmark (Single-Cloud · Tencent Cloud COS `ap-guangzhou`)

Measured in `--release` mode against a **single Tencent Cloud COS bucket (`ap-guangzhou`, virtual-host-style, AWS SigV4, warm TLS keep-alive, incompressible random payloads)** using `crates/shardveil-core/examples/s3_bench.rs`:

### Mode Comparison (`1 KiB` incompressible payload)

| Mode | Shards | Per-Shard | Send P50 / Avg | Recv P50 / Avg | Total Wire |
| --- | --- | --- | --- | --- | --- |
| **`turbo`** | `8+0+4` | `288 B` | **489 ms** / 602 ms | **302 ms** / 304 ms | `3.4 KiB` |
| **`balanced`** *(default)* | `8+0+4` | `4,128 B` | **781 ms** / 775 ms | **607 ms** / 610 ms | `48.4 KiB` |
| **`resilient`** | `8+4+4` | `4,128 B` | **911 ms** / 892 ms | **678 ms** / 688 ms | `64.5 KiB` |
| **`ghost`** | `8+0+4` | `16,416 B` | **2,338 ms** / 2,334 ms | **1,882 ms** / 1,874 ms | `192.4 KiB` |

### Payload Scaling & Micro-Benchmarks (Single-Cloud COS)

| Mode | Payload | Send Avg | Recv Avg | Upload Rate | Download Rate | Wire Ratio |
| --- | --- | --- | --- | --- | --- | --- |
| `turbo` | `32 KiB` | `498 ms` | `317 ms` | `64.3 KiB/s` | `101.1 KiB/s` | `1.54x` |
| `turbo` | `256 KiB` | `544 ms` | `344 ms` | `470.9 KiB/s` | `744.4 KiB/s` | `1.50x` |
| `turbo` | `1 MiB` | `686 ms` | `421 ms` | **`1.46 MiB/s`** | **`2.37 MiB/s`** | **`1.50x`** |
| `balanced` | `1 MiB` | `980 ms` | `673 ms` | **`1.02 MiB/s`** | **`1.49 MiB/s`** | **`1.50x`** |

- **Local CPU Pipeline (Apple Silicon `--release`)**: `1 KiB` takes `0.63 ms` (seal+shard) / `0.46 ms` (open); `1 MiB` sustains **`58.7 MB/s`** seal / **`73.0 MB/s`** open (`48.5 / 67.7 MB/s` with `RS 8+4`).
- **Idle `304 Not Modified` Poll**: **P50 `73.5 ms` / P95 `84.2 ms`** (`0 B` response body).
- **Mixed Traffic Proxy over COS (`turbo`)**: End-to-end `SOCKS5h` / `HTTP CONNECT` connection + HTTP response round-trip **`~3.3–3.4 s`**.

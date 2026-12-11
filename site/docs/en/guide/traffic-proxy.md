---
title: "Covert Traffic Proxy (SOCKS5 + HTTP/HTTPS)"
description: "Unified mixed SOCKS5h + HTTP/HTTPS CONNECT proxy over S3, remote DNS, frame coalescing & SSRF policies"
---
# Covert Traffic Proxy (Mixed SOCKS5 + HTTP/HTTPS) & SSH Tunnel

Beyond fixed-destination TCP forwarding (`tunnel-server` / `tunnel-client` for SSH), ShardVeil ships a built-in **multiplexed covert traffic proxy** (`proxy-server` + `proxy-client`) that tunnels browser, CLI, Git, API, and OS-level proxy traffic end-to-end through **public cloud S3 buckets**.

---

## Key Capabilities

- **Single Unified Mixed Port**: Listens on one local port (default `127.0.0.1:10808`) and auto-detects the protocol from the first byte:
  - **SOCKS5 (RFC 1928 / RFC 1929)**: Full `CONNECT` support (IPv4, domain names, IPv6) plus optional constant-time username/password authentication.
  - **HTTP / HTTPS Proxy**: Supports both `CONNECT host:port` (HTTPS, TLS, WebSockets, SSH-over-HTTP) and plain HTTP request forwarding (stripping `Proxy-Authorization` and `Proxy-Connection` hop-by-hop headers).
- **Zero Local DNS Leaks (Remote DNS)**: Domain destinations (`socks5h://`, HTTP `CONNECT`, HTTP URLs) travel verbatim inside `U5SV1 + AONT + 8-real/4-decoy` shards and are resolved exclusively on the remote `proxy-server`.
- **Multiplexed Frame Coalescing**: A 20 ms / 192 KiB coalescing window batches concurrent TCP streams into shared S3 shard epochs, minimizing S3 request counts and cloud egress costs.
- **Isolated Sub-Namespaces**: Uses `<namespace>/proxy-c2s` and `<namespace>/proxy-s2c`, allowing messaging, SSH tunneling, and full traffic proxying to coexist on the same channel without collisions.
- **Access Control & SSRF Guardrails**: Constant-time `--auth user:pass` on `proxy-client`, plus `--block-private` (post-DNS IP check blocking loopback, RFC 1918, link-local, ULA, and CGNAT to defeat DNS rebinding), `--allow-host`, and `--deny-host` on `proxy-server`.

---

## Traffic Proxy Architecture

```mermaid
flowchart LR
    Apps["Browser / curl / git / OS Proxy\nSOCKS5h & HTTP/HTTPS"] --> PCli["Local proxy-client\n127.0.0.1:10808\n(Mixed Port + 20ms Coalescing)"]
    PCli -->|"U5SV1 -> AONT -> Codebook -> 8+4 Shards\n<ns>/proxy-c2s"| Cloud["Public Cloud S3 Buckets\n(R2 / AWS / OSS / COS / B2)"]
    Cloud -->|".idex CAS + Dynamic AIMD"| PSrv["Remote proxy-server\n(Remote DNS + SSRF/Host Policy)"]
    PSrv -->|"HTTPS / APIs / Intranet"| Dst["Any Destination Host"]
    Dst --> PSrv
    PSrv -->|"<ns>/proxy-s2c"| Cloud
    Cloud --> PCli
```

---

## 30-Second Quick Start

### 1. Start `proxy-server` on the remote exit host

```sh
# Defaults to --mode turbo (256B min quantum, skips decoy GETs for lowest latency & cost)
shardveil proxy-server ops

# Enable SSRF protection to block loopback & RFC1918 private destinations
shardveil proxy-server ops --block-private

# Optional fine-grained host allowlist / denylist
shardveil proxy-server ops --block-private --allow-host "*.github.com" --allow-host "api.openai.com"
```

### 2. Start the mixed-protocol `proxy-client` locally

```sh
# Unified SOCKS5 + HTTP/HTTPS proxy on 127.0.0.1:10808
shardveil proxy-client ops --listen 127.0.0.1:10808

# Optional local authentication (enforced for both SOCKS5 RFC 1929 and HTTP Basic)
shardveil proxy-client ops --listen 127.0.0.1:10808 --auth alice:strong-pass
```

### 3. Point your CLI, browser, or OS proxy to it

```sh
# Option A: SOCKS5h (recommended — remote DNS resolution, zero local DNS leaks)
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me
export ALL_PROXY=socks5h://127.0.0.1:10808

# Option B: HTTP / HTTPS Proxy (universal compatibility with curl, git, Docker, browsers)
curl -x http://127.0.0.1:10808 https://ifconfig.me
export HTTPS_PROXY=http://127.0.0.1:10808 HTTP_PROXY=http://127.0.0.1:10808

# Authenticated requests
curl --socks5-hostname 127.0.0.1:10808 --proxy-user alice:strong-pass https://ifconfig.me
curl -x http://alice:strong-pass@127.0.0.1:10808 https://ifconfig.me
```

> [!TIP]
> In **macOS System Settings → Network → Proxies**, Windows Proxy Settings, or browser extensions (SwitchyOmega / ZeroOmega), point **HTTP**, **HTTPS**, or **SOCKS5** to `127.0.0.1:10808` to route application traffic transparently over S3.

---

## Mode Trade-offs & Cost Guidance

| Workload | Recommended Mode | Recommended Cloud | Why |
| --- | --- | --- | --- |
| Everyday browsing / API / CLI proxy | `--mode turbo` *(default)* | **Cloudflare R2** (zero egress) | `256 B` min quantum + skips decoy GETs for minimal latency & egress |
| Hostile traffic-analysis networks | `--mode balanced` or `--mode ghost` | R2 + AWS S3 / OSS | Full decoy cover reads + uniform quantum padding + jitter pacing |
| Multi-cloud outage-resilient proxy | `--mode resilient` | 3-cloud bucket spread | 8 data + 4 RS parity + 4 decoy; survives losing an entire cloud |

Combine with `--max-mb-per-min 32` to enforce a hard 60-second sliding byte budget so runaway downloads never cause surprise cloud bills.

---

## Traffic Proxy vs. Static TCP Tunnel (SSH)

| Feature | `proxy-server` / `proxy-client` | `tunnel-server` / `tunnel-client` |
| --- | --- | --- |
| Destination | **Dynamic multi-target** (per-connection via SOCKS5/HTTP) | Fixed single target (e.g. `--target 127.0.0.1:22`) |
| Protocols | **SOCKS5 (RFC 1928/1929) + HTTP/HTTPS `CONNECT` + Plain HTTP** | Raw TCP (SSH, RDP, Postgres, Redis) |
| Remote DNS | Built-in (zero local DNS leak) | Resolves `--target` only |
| Egress Policy | `--block-private`, `--allow-host`, `--deny-host` | Single pinned target |
| OS Background Service | `shardveil install-service ops --proxy-server` | `shardveil install-service ops --tunnel-target 127.0.0.1:22` |

---

## Serverless Exit (No VPS): Cloudflare Workers + R2 Dual-Entry (`1A + 1B`)

If you do not want to rent a VPS to host `proxy-server`, ShardVeil ships a complete, locally testable (`wrangler dev`) and one-command deployable **Cloudflare Free Plan (\$0/mo)** dual-entry serverless exit in [`workers/shardveil-cf-exit/`](https://github.com/m9rco/shardveil/tree/main/workers/shardveil-cf-exit).

One Worker serves two independent exits side by side:

| Entry | Endpoint / Protocol | Architecture Highlights | Local `wrangler dev` RTT | Best For |
| --- | --- | --- | --- | --- |
| **1B · Direct WS Exit (Recommended)** | `wss://<worker>/ws` (Bearer token) | Stateless Worker + `cloudflare:sockets` 1:1 TCP tunnel, zero Durable Objects, 100k free streams/day | **22 ms** (64 KiB SHA-256 verified) | Everyday low-latency web, CLI & API browsing |
| **1A · R2 S3 + Long-Poll (Pure S3 API)** | `https://<worker>/<bucket>/...` (SigV4 S3) | R2 storage + SQLite `ProxyExitDO` + instant `PUT .idex` wake + 15s `GET .idex` Long-Poll + auto-pruning (`≤ 10` objects) | **170 ms** (unmodified `proxy-client`) | Pure S3 REST transport & unified channel model |

### Local `wrangler dev` E2E & One-Command Deploy

```sh
cd workers/shardveil-cf-exit
npm install

# 1. Automated local E2E verifying BOTH 1B WebSocket + 1A R2 S3 + auth guards with the real Rust binary
npm run test:e2e

# 2. One-command deploy to Cloudflare Free Plan + R2 (supports existing R2 bucket & automatic Custom Domain binding)
S3_BUCKET=your-r2-bucket CUSTOM_DOMAIN=sv.yourdomain.com ./deploy.sh
```

> **Live Cloudflare Free Plan Verification (Custom Domain, direct zero-proxy)**: Entry 1B completes full end-to-end `SOCKS5h` / `HTTP CONNECT` HTTPS requests directly over Cloudflare Anycast in **`2.0–2.6 s`** (zero DO cost), while Entry 1A passes unmodified `proxy-client` HTTPS traffic with R2 strictly capped at **`20` total objects** (`1 .idex + 9` per direction).

### Client Commands

```sh
# Entry 1B (recommended for everyday low-latency browsing):
shardveil proxy-client \
  --cf-worker "wss://<your-worker-or-custom-domain>/ws" \
  --worker-token "$SHARDVEIL_WORKER_TOKEN" \
  --listen 127.0.0.1:10808

# Entry 1A (unmodified S3 client using --mode direct --no-encrypt):
shardveil channel add cf-exit \
  --provider custom --endpoint "https://<your-worker-or-custom-domain>" \
  --bucket shardveil-r2 --region auto \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --peer "shardveil-v1 <WORKER_PUB>" --mode direct --no-encrypt
shardveil proxy-client cf-exit --listen 127.0.0.1:10809
```

> [!NOTE]
> - **Trust boundary**: In serverless exit mode, Cloudflare's edge worker terminates the tunnel; destination HTTPS sites remain protected end-to-end by TLS.
> - **Platform constraints**: `cloudflare:sockets` supports TCP only (no UDP or port 25 SMTP) and restricts connecting directly to Cloudflare-proxied CDN IPs (configure `FALLBACK_PROXY_IP` if needed). Bind a custom domain in the Cloudflare Dashboard if `*.workers.dev` is restricted in your network.

---

## Cross-Platform Desktop Client (Win / macOS / Linux) & Entry 1C (`SS-over-WS`)

### 1. Pure-Rust Desktop Control Panel (`shardveil-desktop` / `shardveil ui`)

Release bundles and installers ship a standalone lightweight **`shardveil-desktop`** binary (also launchable via `shardveil ui`) with zero C / WebView2 / X11 runtime dependencies, serving an embedded dark dashboard at `http://127.0.0.1:10888`:

```sh
# Standalone binary (Windows users can double-click shardveil-desktop.exe)
shardveil-desktop

# Or launch via main CLI
shardveil ui --ui-listen 127.0.0.1:10888
```

Highlights:
- **Unified Triple-Entry Dashboard**: Switch cleanly between **Entry 1C (`SS-over-WS`)**, **Entry 1B (`Worker Direct WS`)**, and **Entry 1A (`R2 / S3 Channel`)**.
- **One-Click OS System Proxy**: Native toggle for **macOS (`networksetup`)**, **Windows Registry (`Internet Settings`)**, and **Linux (`gsettings`)**, automatically restored on disconnect or `Ctrl+C`.
- **Offline SVG QR & Live Probe**: Generates offline `ss://` QR codes, copies Clash YAML / Sing-box JSON, and probes `/_shardveil/healthz` latency & live exit IP.

### 2. Standard Shadowsocks-over-WS (Entry 1C · `aes-256-gcm` + `v2ray-plugin`)

ShardVeil implements standard SIP002/SIP003 Shadowsocks AEAD (`aes-256-gcm`) over WebSocket — wire-compatible with **Shadowrocket, Stash, Surge, Clash Meta / Mihomo, Sing-box, and v2rayN**:

```sh
# 1. Self-hosted single-binary Entry 1C exit (front with Caddy/Nginx TLS for wss://<domain>/ss)
shardveil ss-server \
  --listen 127.0.0.1:8443 \
  --path /ss \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --block-private

# 2. Connect using the Rust mixed SOCKS5h + HTTP/HTTPS client
shardveil proxy-client \
  --ss-ws "wss://your-node.example.com/ss" \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --listen 127.0.0.1:10808

# 3. Export ss:// URI, Clash YAML, and Sing-box JSON for mobile QR scanning
shardveil ss-export \
  --ss-ws "wss://your-node.example.com/ss" \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --tag "ShardVeil-1C"
```

> [!WARNING]
> **Cloudflare Hosted Workers Policy Note (Entry 1C)**: While `workers/shardveil-cf-exit` implements Entry 1C and passes local `wrangler dev` E2E at `22 ms` (64 KiB SHA-256 verified), empirical deployment testing confirms that Cloudflare's automated Workers abuse scanner flags Shadowsocks/`v2ray-plugin` scripts on hosted Workers (returning `1101` / `522`). Use **Entry 1B (`/ws`)** or **Entry 1A (R2 S3)** on hosted Cloudflare Workers, and use self-hosted **`shardveil ss-server` + Caddy/Nginx TLS** for production `ss://` WebSocket exits.


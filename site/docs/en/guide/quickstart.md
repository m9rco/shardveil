---
title: "Quick Start & One-Line Install"
description: "Multi-cloud S3 pairing by default, one-line install, shell completions, traffic proxy & SSH tunnel"
---
# Quick Start & One-Line Install

Get up and running with **ShardVeil** in 3 minutes: one-line installation with default shell completions, multi-cloud P2P pairing (**no self-hosted server required**), encrypted messaging/files, **Mixed SOCKS5 + HTTP/HTTPS traffic proxy**, and TCP-over-S3 SSH tunnels.

---

## 1. One-Line Install (Client-Only by Default + Auto Shell Completions)

The installer defaults to installing **`shardveil`** only (connecting directly to public cloud S3 buckets such as Cloudflare R2, AWS S3, Aliyun OSS, Tencent COS, or Backblaze B2), verifies `SHA256SUMS`, and **installs Bash / Zsh / Fish / PowerShell completions automatically**.

### macOS & Linux (Apple Silicon / Intel / x86_64 / ARM64 / static musl)

```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
```

Useful flags (passed via `sh -s --`):

```sh
# Optional add-on: also install the self-hosted zero-knowledge S3 server `shardveil-s3`
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role both

# Force zero-dependency static musl build on Linux (Alpine / minimal containers / older distros)
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --libc musl

# Custom install prefix
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --prefix /usr/local
```

### Windows PowerShell (x86_64 & ARM64 MSVC)

```powershell
irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex
```

---

## 2. Multi-Cloud P2P Pairing (Zero Self-Hosted Infrastructure)

Initialize Ed25519 + X25519 identities on both peers and exchange public lines (`shardveil-v1 ...`):

```sh
shardveil init
shardveil fingerprint
```

Create a channel backed by **Cloudflare R2** (recommended primary bucket — zero egress fees), then optionally spread shards horizontally across **AWS S3** and **Aliyun OSS**:

```sh
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <PEER_PUBLIC_LINE>" \
  --mode resilient --max-mb-per-min 32

# Optional: add cloud #2 and #3 for 3-cloud outage-resilient KeyedSpread routing
shardveil channel add-bucket ops --label aws-us --provider aws --region us-east-1 \
  --bucket edge-aws --access-key "$AWS_AK" --secret-key "$AWS_SK"

shardveil channel add-bucket ops --label oss-hk --provider oss --region cn-hongkong \
  --bucket edge-oss --access-key "$OSS_AK" --secret-key "$OSS_SK"
```

Export a pairing deep link (`shardveil://channel?...`) for another CLI peer or the **iOS / macOS Companion App**:

```sh
shardveil channel uri ops
```

---

## 3. Encrypted Messaging, File Drop & `.idex` Inspection

```sh
# Send encrypted text (U5SV1 -> AONT -> Codebook -> 8+4 Shards -> Multi-Cloud + AIMD -> .idex CAS)
shardveil send ops "hello multi-cloud shardveil"

# Override mode or migrate smoothly across any of the 5 .idex magic headers
shardveil send ops "high stealth drop" --mode ghost --magic U5S2C --note "rollout-v2"

# Send an encrypted file with end-to-end BLAKE3 verification
shardveil send ops --file ./report.tar.gz

# Receive unread commits or watch continuously (zero-egress 304 Not Modified polling)
shardveil recv ops --out-dir ./received
shardveil watch ops --out-dir ./received

# Inspect the live authenticated .idex pointer & multi-cloud routing state
shardveil inspect ops
```

---

## 4. Covert Traffic Proxy (SOCKS5 + HTTP/HTTPS) & SSH Tunnel

Both proxy and tunnel commands default to `--mode turbo` (`256 B` min quantum + skips decoy GETs for minimal latency & egress cost):

### A. Mixed Traffic Proxy (SOCKS5h + HTTP/HTTPS `CONNECT`, Remote DNS)

```sh
# Remote exit host (add --block-private for SSRF protection)
shardveil proxy-server ops --mode turbo

# Local unified mixed port (auto-detects SOCKS5 & HTTP/HTTPS, optional --auth user:pass)
shardveil proxy-client ops --listen 127.0.0.1:10808 --mode turbo

# Route browsers, curl, git, or OS traffic through S3
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me
curl -x http://127.0.0.1:10808 https://ifconfig.me
```

### B. Fixed-Target TCP Tunnel (e.g. SSH)

```sh
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
ssh -p 10022 user@127.0.0.1
```

Install a native background service (macOS LaunchAgent / Linux `systemd --user` / Windows WinSW XML):

```sh
shardveil install-service ops --proxy-server
# Or for SSH tunnel: shardveil install-service ops --tunnel-target 127.0.0.1:22
```

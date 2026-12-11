---
title: "iOS / macOS Native Companion"
description: "Zero-FFI pure Swift + Apple CryptoKit app with byte-for-byte Rust parity and cloud-first P2P"
---
# iOS / macOS Native Companion App (`ShardVeilKit` + `ShardVeilApp`)

ShardVeil ships a **zero-FFI, pure Swift + Apple `CryptoKit`** native companion app for **iOS 17+ / iPadOS 17+ / macOS 14+** with **100% byte-for-byte wire parity** against the Rust `shardveil` CLI.

> **Public Cloud P2P by Default**: The companion app defaults to **Cloudflare R2 (zero egress)**, **AWS S3**, **Aliyun OSS**, **Tencent COS**, and **Backblaze B2** as zero-knowledge P2P relays — **no self-hosted server needed**. Custom / self-hosted `shardveil-s3` endpoints remain available as an optional preset.

---

## Highlights

- **Pure Swift Protocol Engine (`apple/ShardVeilKit`)**:
  - Native Apple `CryptoKit` (`Ed25519`, `X25519`, `HKDF-SHA256`, `AES-256-GCM`, `ChaCha20-Poly1305`) + Apple `Compression` (RFC 1951 Raw DEFLATE) implementing `U5SV1` double-layer AEAD.
  - Zero-dependency pure Swift `BLAKE3` (hash, `deriveKey`, streaming XOF), `AONT`, built-in 16-page bijective `Codebook` (ID `f9c5100f911eaa4cec4571a78e5acd96`, matching Rust byte-for-byte), GF(2⁸) systematic Vandermonde `Reed-Solomon`, multi-bucket `BucketRouter`, all five `.idex` magic headers, and actor-based Dynamic AIMD + 60s byte budget control.
  - Verified in CI on every commit by `./scripts/test-apple-parity.sh` (live bidirectional Rust CLI ↔ Swift `ShardVeilKit` interop across `8+4`, `8+4+4` RS, DEFLATE, and `SV5MP` → `U5S2C` migration).
- **Universal SwiftUI App (`apple/ShardVeilApp`)**:
  - Single codebase building **iOS 17+** (iPhone/iPad) and **macOS 14+** (Universal Apple Silicon + Intel), with Keychain seed persistence, `shardveil://channel?...` deep-link import, multi-cloud bucket management, mode switcher, encrypted messaging/file transfer, and live `.idex` inspector.
  - **Built-in Serverless Proxy Exit (`ProxyExitView`)**: Configure `1C SS-over-WS` / `1B Worker WS` / `1A R2 S3` profiles, render native offline `CoreImage` (`CIQRCodeGenerator`) `ss://` QR codes (instant iPhone global proxy via Shadowrocket / Stash / Surge / Clash Mi with zero \$99 Apple Developer account required), copy Clash YAML / Sing-box JSON / desktop CLI commands, and run live `/_shardveil/healthz` + WebSocket handshake probes.
  - **Optional System VPN Extension Skeleton (`apple/ShardVeilTunnelExtension/`)**: Ships a ready-to-enable `NEPacketTunnelProvider` backed by App Group `group.io.github.m9rco.shardveil`, kept outside default unsigned CI targets so unsigned IPA/macOS builds stay green.

---

## 30-Second Pairing with Rust CLI

```sh
# 1. On desktop/server Rust CLI: add channel and export pairing URI
shardveil init
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <APPLE_APP_PUBLIC_LINE>" --mode balanced

shardveil channel uri ops
```

2. Open ShardVeil on iOS/macOS → tap **+** → **Import from Clipboard** (or tap the `shardveil://channel?...` link directly) → enter your cloud bucket credentials and start exchanging E2E encrypted messages & files immediately.

---

## Prebuilt Releases & Local XcodeGen Build

Every GitHub Release attaches:
- **macOS 14+**: `ShardVeil-macOS.zip` (ad-hoc signed Universal binary; run `xattr -cr /Applications/ShardVeil.app` if Gatekeeper prompts)
- **iOS 17+**: `ShardVeil-iOS-unsigned.ipa` (install via AltStore, Sideloadly, or resign in Xcode with your personal Apple ID)

To build and test locally (requires Xcode 16+ and `brew install xcodegen`):

```sh
./scripts/build-apple.sh test           # Pure-Swift ShardVeilKit unit tests
./scripts/test-apple-parity.sh          # Live Rust <-> Swift bidirectional parity test
./scripts/build-apple.sh generate       # Generate apple/ShardVeil.xcodeproj
open apple/ShardVeil.xcodeproj
./scripts/build-apple.sh ipa            # Build ShardVeil-iOS-unsigned.ipa
./scripts/build-apple.sh macos-zip      # Build ShardVeil-macOS.zip
```

# ShardVeilTunnelExtension (`NEPacketTunnelProvider` Skeleton)

This directory contains an optional Apple `NetworkExtension` (`NEPacketTunnelProvider`) skeleton so teams with a paid Apple Developer Program membership (\$99/year) can wrap ShardVeil's Serverless / SS-over-WS proxy as a first-party iOS & macOS system VPN.

> **No Apple Developer account?** You do **not** need this extension for iPhone global proxying. Open **ShardVeil -> Serverless 代理出口 -> Entry 1C (SS-over-WS)**, scan the built-in offline `ss://` QR code directly inside **Shadowrocket**, **Stash**, **Surge**, or **Clash Mi**, and connect immediately.

## Why It Is Not Enabled by Default in `apple/project.yml`

Unsigned CI builds (`./scripts/build-apple.sh`) and free personal Apple IDs cannot sign `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) entitlements. Keeping `PacketTunnelProvider.swift` outside `ShardVeilApp/` ensures unsigned `.ipa` / `.app` builds stay green out of the box.

## Enabling in Xcode (Paid Apple Developer Account)

1. Open `apple/ShardVeil.xcodeproj` in Xcode and set your **Development Team** in `apple/Signing.xcconfig`.
2. Add a new **Network Extension -> Packet Tunnel** target named `ShardVeilTunnelExtension` (Bundle ID `io.github.m9rco.shardveil.tunnel`).
3. Replace the template `PacketTunnelProvider.swift` with `apple/ShardVeilTunnelExtension/PacketTunnelProvider.swift`.
4. Enable **App Groups** (`group.io.github.m9rco.shardveil`) and **Personal VPN / Network Extensions (Packet Tunnel)** on both `ShardVeil-iOS` and `ShardVeilTunnelExtension`.
5. Link either the Rust `shardveil-agent` staticlib (`cargo build --target aarch64-apple-ios`) or a pure-Swift `URLSessionWebSocketTask` local loopback listener on `127.0.0.1:<localListenPort>` inside `startTunnel` before invoking `completionHandler(nil)`.
6. `ShardVeilApp` automatically mirrors `ServerlessProxyProfile` JSON into `UserDefaults(suiteName: "group.io.github.m9rco.shardveil")` under key `"serverless_proxy_profile"`.

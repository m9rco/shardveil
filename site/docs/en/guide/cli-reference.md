---
title: "CLI Reference & Shell Completions"
description: "All shardveil commands, traffic proxy, SSH tunnel, config paths, and Bash/Zsh/Fish/PowerShell completions"
---
# CLI Reference & Shell Completions

Complete command reference for the cross-platform `shardveil` CLI (and optional self-hosted `shardveil-s3` server).

---

## Configuration Directory & Environment Variables

| Variable / File | Description |
| --- | --- |
| `SHARDVEIL_CONFIG_DIR` | Override config root directory (highest priority) |
| macOS / Linux default | `$XDG_CONFIG_HOME/shardveil` or `~/.config/shardveil` (`0700` dir, `0600` key files) |
| Windows default | `%APPDATA%\shardveil` (fallback `%USERPROFILE%\.config\shardveil`) |
| `identity.json` | Local Ed25519 + X25519 32-byte master seed & fingerprint |
| `channels.json` | Paired multi-cloud channel profiles, modes, RS geometry, and rate guardrails |
| `cursors.json` | Local per-channel last-seen `epoch` and `ETag` cursors |
| `SHARDVEIL_S3_ACCESS_KEY` / `SHARDVEIL_S3_SECRET_KEY` | S3 credentials via env (avoids shell history leakage) |

---

## `shardveil` Subcommands

### Identity & Channel Pairing
```sh
shardveil init [--force] [--seed-b64 <32B-BASE64>]
shardveil fingerprint
shardveil modes
shardveil channel add <name> --provider r2|aws|oss|cos|b2|custom --bucket <B> --peer "shardveil-v1 ..." [--endpoint <URL>] [--mode balanced] [--max-mb-per-min 32]
shardveil channel add-bucket <name> --label <L> --provider aws|oss|cos|b2|r2|custom --bucket <B> [--weight 1] [--no-mirror-idex]
shardveil channel uri <name>
shardveil channel list
```

### Messaging, File Drop & Diagnostics
```sh
shardveil send <channel> "plaintext" [--mode <MODE>] [--magic <MAGIC>] [--note <TLV>] [--json]
shardveil send <channel> --file ./archive.tar.gz [--json]
shardveil recv <channel> [--from-epoch <N>] [--out-dir ./received] [--mode <MODE>] [--json]
shardveil watch <channel> [--out-dir ./received] [--mode <MODE>] [--json]
shardveil inspect <channel>
shardveil bench <channel> [--size 4096] [--rounds 5] [--mode balanced]
```

### Hybrid Assembly Codebooks
```sh
shardveil codebook info [--file ./custom.json]
shardveil codebook export [--out ./builtin.json]
shardveil codebook generate --name my-team-dict --out ./custom.json
```

### Covert Traffic Proxy (Mixed SOCKS5 + HTTP/HTTPS), SSH Tunnel & OS Service
```sh
# Mixed SOCKS5 + HTTP/HTTPS CONNECT + Plain HTTP traffic proxy (remote DNS, frame coalescing)
shardveil proxy-server <channel> [--mode turbo] [--block-private] [--allow-host "*.example.com"] [--deny-host "*.internal"] [--connect-timeout-secs 15]
shardveil proxy-client <channel> [--listen 127.0.0.1:10808] [--auth user:pass] [--mode turbo]

# Fixed-target TCP-over-S3 tunnel (e.g. SSH)
shardveil tunnel-server <channel> --target 127.0.0.1:22 [--mode turbo]
shardveil tunnel-client <channel> --listen 127.0.0.1:10022 [--mode turbo]

# Generate native background service (macOS LaunchAgent / Linux systemd --user / Windows WinSW)
shardveil install-service <channel> [--proxy-server | --tunnel-target 127.0.0.1:22]
```

---

## Shell Completions

Installed automatically by `install.sh` and `install.ps1`. Regenerate anytime with:

| Shell | Command | Default Install Path |
| --- | --- | --- |
| **Bash** | `shardveil completions bash` | `~/.local/share/bash-completion/completions/shardveil` |
| **Zsh** | `shardveil completions zsh` | `~/.zfunc/_shardveil` |
| **Fish** | `shardveil completions fish` | `~/.config/fish/completions/shardveil.fish` |
| **PowerShell** | `shardveil completions powershell` | `%LOCALAPPDATA%\ShardVeil\bin\completions\_shardveil.ps1` |
| **Elvish** | `shardveil completions elvish` | stdout or `--out <path>` |

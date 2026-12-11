---
title: "CLI 命令与 Shell 补全"
description: "shardveil 与 shardveil-s3 全命令参数、代理与隧道、配置目录与自动补全"
---
# CLI 命令参考与 Shell 补全指南

本文档覆盖 `shardveil` 与 `shardveil-s3` 两个跨平台 CLI 的全部子命令、配置目录规范及多 Shell 补全配置方式。

---

## 配置文件与环境变量

| 变量 / 路径 | 说明 |
| --- | --- |
| `SHARDVEIL_CONFIG_DIR` | 显式覆盖配置根目录（最高优先级） |
| macOS / Linux 默认目录 | `$XDG_CONFIG_HOME/shardveil` 或 `~/.config/shardveil`（目录 `0700`，密钥文件 `0600`） |
| Windows 默认目录 | `%APPDATA%\shardveil`（回退 `%USERPROFILE%\.config\shardveil`） |
| `identity.json` | 本地 Ed25519 + X25519 主种子与公钥指纹 |
| `channels.json` | 已配对频道配置（含多云 `extra_buckets`、RS 冗余、路由策略与限速档位） |
| `cursors.json` | 各频道本地已读 `epoch` 与 `ETag` 游标 |
| `SHARDVEIL_S3_ACCESS_KEY` / `SHARDVEIL_S3_SECRET_KEY` | S3 鉴权凭据环境变量（免明文出现在命令历史中） |

---

## `shardveil` 子命令一览

### 身份与配对

```sh
shardveil init [--force] [--seed-b64 <32B-base64>]
shardveil fingerprint
shardveil channel add <name> --endpoint <url> --bucket <bucket> --peer <pub> \
  [--pin <SHA256:...>] [--psk <secret>] [--namespace <ns>] \
  [--real-shards 8] [--rs-parity 0] [--decoy-shards 4] \
  [--routing keyed-spread|round-robin|weighted] \
  [--magic U5SV1|IDEX1|IDX5A|SV5MP|U5S2C] \
  [--pacing stealth|balanced|performance] \
  [--codebook <path.json>] [--prune-old-epochs] [--create-bucket]

# 通过 shardveil:// 链接导入
shardveil channel add <name> --uri "shardveil://channel?..." --access-key ... --secret-key ...

# 挂载 / 移除多云横向分片桶
shardveil channel add-bucket <channel> --label <name> --endpoint <url> --bucket <bucket> \
  --access-key <ak> --secret-key <sk> [--region us-east-1] [--weight 1] [--no-mirror-idex] [--create-bucket]
shardveil channel remove-bucket <channel> <label>

# 导出配对 URI / 列出频道
shardveil channel uri <name>
shardveil channel list
```

### 加密收发、监控与诊断

```sh
shardveil send <channel> "plaintext" [--magic <MAGIC>] [--pacing <PROFILE>] [--note <TLV>] [--json]
shardveil send <channel> --file ./archive.tar.gz [--json]
shardveil recv <channel> [--from-epoch <N>] [--out-dir ./received] [--pacing <PROFILE>] [--json]
shardveil watch <channel> [--out-dir ./received] [--pacing <PROFILE>] [--json]
shardveil inspect <channel>
shardveil bench <channel> [--size 4096] [--rounds 5] [--pacing balanced]
```

### 混合组装字典（Codebook）

```sh
shardveil codebook info [--file ./custom.json]
shardveil codebook export [--out ./builtin.json]
shardveil codebook generate --name my-team-dict --out ./custom.json
```

### 隐蔽流量代理（Mixed SOCKS5 + HTTP/HTTPS）、SSH 隧道与系统服务

```sh
# 混合流量代理（单端口自动识别 SOCKS5 + HTTP/HTTPS CONNECT + 明文 HTTP）
shardveil proxy-server <channel> [--mode turbo] [--block-private] [--allow-host "*.example.com"] [--deny-host "*.internal"]
shardveil proxy-client <channel> [--listen 127.0.0.1:10808] [--auth user:pass] [--mode turbo]

# 固定目标 TCP-over-S3 隧道（如 SSH）
shardveil tunnel-server <channel> --target 127.0.0.1:22 [--mode turbo]
shardveil tunnel-client <channel> --listen 127.0.0.1:10022 [--mode turbo]

# 安装原生系统常驻服务（macOS LaunchAgent / Linux systemd --user / Windows WinSW）
shardveil install-service <channel> [--proxy-server | --tunnel-target 127.0.0.1:22]
```

---

## Shell 自动补全（Completions）

通过一键安装脚本安装时，以下全部补全文件都会**默认自动写入**对应目录。你也可以随时手动重新生成：

| Shell | 生成命令 | 默认写入路径 |
| --- | --- | --- |
| **Bash** | `shardveil completions bash` | `~/.local/share/bash-completion/completions/shardveil` |
| **Zsh** | `shardveil completions zsh` | `~/.zfunc/_shardveil`（并自动确保 `~/.zshrc` 加载 `~/.zfunc`） |
| **Fish** | `shardveil completions fish` | `~/.config/fish/completions/shardveil.fish` |
| **PowerShell** | `shardveil completions powershell` | `%LOCALAPPDATA%\ShardVeil\bin\completions\_shardveil.ps1`（自动注册至 `$PROFILE`） |
| **Elvish** | `shardveil completions elvish` | 输出到 stdout 或 `--out <path>` |

`shardveil-s3` 同样内置完全一致的 `shardveil-s3 completions <shell> [--out <path>]` 子命令。

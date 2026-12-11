---
title: "快速开始与一键安装"
description: "macOS / Linux / Windows 一键安装、默认 Shell 补全、配对与 TCP 隧道上手"
---
# 快速开始与一键安装

本指南带你在 3 分钟内完成 **ShardVeil** 的安装、Shell 自动补全配置、零知识 S3 服务端部署、双端身份配对，以及加密消息、文件投递与 TCP-over-S3 隐蔽隧道的实战体验。

## 1. 一键安装（默认自动写入 Shell Completion）

每个预编译发行包均同时包含两个二进制：
- `shardveil`：端到端加密消息、文件投递、通道管理与 TCP-over-S3 隧道客户端 / 守护进程
- `shardveil-s3`：完整实现 AWS SigV4 与 S3 REST 接口的零知识中继服务端

安装脚本会自动校对 `SHA256SUMS`，并在安装二进制的同时**默认写入 Bash / Zsh / Fish / PowerShell 补全脚本**。

### macOS & Linux（支持 Apple Silicon / Intel / x86_64 / ARM64 / 静态 musl）

```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
```

常用参数（通过 `sh -s --` 传递）：

```sh
# 仅安装客户端，或仅安装 S3 中继服务端
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role agent
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role s3

# Linux 强制使用零依赖静态 musl 构建（Alpine / 老旧发行版 / 极简容器）
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --libc musl

# 自定义安装目录或跳过补全安装
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --prefix /usr/local
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --no-completions
```

### Windows（PowerShell，支持 x86_64 & ARM64 MSVC）

```powershell
irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex
```

默认将 `shardveil.exe` 与 `shardveil-s3.exe` 安装到 `%LOCALAPPDATA%\ShardVeil\bin`，自动加入用户 `PATH`，并在 PowerShell `$PROFILE` 中幂等注册补全脚本（如需跳过补全，可下载脚本后使用 `.\install.ps1 -NoCompletions`）。

### 手动导出或重装补全脚本

```sh
# 为任意 Shell 手动生成补全（bash / zsh / fish / powershell / elvish）
shardveil completions zsh --out ~/.zfunc/_shardveil
shardveil-s3 completions zsh --out ~/.zfunc/_shardveil-s3
```

---

## 2. 启动零知识 S3 服务端（或接入任意第三方 S3/R2/MinIO）

在公网 VPS 或本地启动 `shardveil-s3`：

```sh
shardveil-s3 \
  --listen 127.0.0.1:9000 \
  --access-key AKIA_SHARDVEIL \
  --secret-key your-strong-s3-secret \
  --bucket telemetry-prod \
  --data-dir ./s3-data \
  --ttl-secs 86400
```

> [!TIP]
> 若希望完全零磁盘落盘（纯内存无痕中继），可将 `--data-dir` 替换为 `--ephemeral`。如果已有 AWS S3、Cloudflare R2、MinIO、阿里云 OSS 或腾讯云 COS 桶，可跳过本步直接使用。

---

## 3. 初始化双端身份并完成配对

在 **节点 A（Alice）** 与 **节点 B（Bob）** 分别初始化本地身份密钥（自动生成 Ed25519 + X25519 密钥对，私钥文件权限 `0600`）：

```sh
shardveil init
# 输出示例：
# Fingerprint : SHA256:OnYiR+ClDxRc++A/wvQhXY/Xg9rSyC6EouSR6wytvt0
# Public Line : shardveil-v1 ...
```

双方核对 `SHA256:...` 指纹后，在 Alice 上注册频道并导出一键配对链接：

```sh
shardveil channel add ops \
  --endpoint http://127.0.0.1:9000 \
  --bucket telemetry-prod \
  --access-key AKIA_SHARDVEIL \
  --secret-key your-strong-s3-secret \
  --namespace edge/v2 \
  --peer "shardveil-v1 <BOB_PUBLIC_B64>" \
  --pin "SHA256:<BOB_PIN>" \
  --psk "optional-post-quantum-psk" \
  --pacing balanced

# 导出配对 URI 发给 Bob
shardveil channel uri ops
```

在 Bob 上通过 URI 一键导入：

```sh
shardveil channel add ops \
  --uri "shardveil://channel?..." \
  --access-key AKIA_SHARDVEIL \
  --secret-key your-strong-s3-secret \
  --namespace edge/v2
```

---

## 4. 发送加密消息、文件与查验 `.idex`

```sh
# 1. 发送加密文本（默认 8 真 + 4 诱饵 = 12 个 N-1 分片 + SV5MP 原子指针）
shardveil send ops "hello covert s3 world"

# 2. 平滑切换任意五魔术头（IDEX1 / U5SV1 / IDX5A / SV5MP / U5S2C）
shardveil send ops "smooth upgrade" --magic U5S2C --note "rollout-v2"

# 3. 发送加密文件（附带 BLAKE3 端到端校验）
shardveil send ops --file ./report.tar.gz

# 4. 接收并自动保存文件，或持续监听
shardveil recv ops --out-dir ./received
shardveil watch ops --out-dir ./received

# 5. 查验远端 .idex 原子指针、分片几何、防回滚链与路由策略
shardveil inspect ops
```

---

## 5. 启动隐蔽 TCP-over-S3 隧道与跨平台后台服务

将内网主机上的 SSH（`127.0.0.1:22`）或任意内部 TCP 服务通过 S3 桶端到端加密转发：

```sh
# 内网出口主机
shardveil tunnel-server ops --target 127.0.0.1:22 --pacing performance

# 本地入口主机
shardveil tunnel-client ops --listen 127.0.0.1:10022 --pacing performance

# 连接本地端口即可穿透 S3 桶直达内网 SSH
ssh -p 10022 user@127.0.0.1
```

一键生成当前操作系统的后台常驻服务配置（macOS LaunchAgent / Linux `systemd --user` / Windows WinSW XML）：

```sh
shardveil install-service ops --tunnel-target 127.0.0.1:22
```

---
title: "快速开始与一键安装"
description: "默认多云 S3 上手、一键安装、Shell 补全、流量代理与 SSH 隧道实战"
---
# 快速开始与一键安装

本指南带你在 3 分钟内完成 **ShardVeil** 的安装、默认 Shell 自动补全配置、多云 S3 频道配对（默认无需自建服务器），以及加密消息、文件投递与 TCP-over-S3 隐蔽隧道实战。

## 1. 一键安装（默认仅装客户端 + 自动写入 Shell Completion）

一键安装脚本默认仅安装 **`shardveil`** 客户端/守护进程（面向 AWS S3 / Cloudflare R2 / OSS / COS / B2 等公有云桶），自动校对 `SHA256SUMS`，并**默认写入 Bash / Zsh / Fish / PowerShell 自动补全脚本**。

### macOS & Linux（支持 Apple Silicon / Intel / x86_64 / ARM64 / 静态 musl）

```sh
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh
```

常用参数（通过 `sh -s --` 传递）：

```sh
# 可选附加功能：同时安装自建零知识 S3 服务端 shardveil-s3（或仅安装服务端 --role s3）
curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role both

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

默认将 `shardveil.exe` 安装到 `%LOCALAPPDATA%\ShardVeil\bin`，自动加入用户 `PATH`，并在 PowerShell `$PROFILE` 中幂等注册补全脚本（如需附加安装自建服务端 `shardveil-s3.exe`，可传 `-Role both`）。

---

## 2. 初始化双端身份并接入多云 S3 桶（推荐默认方式）

在 **节点 A（Alice）** 与 **节点 B（Bob）** 分别初始化本地身份密钥（自动生成 Ed25519 + X25519 密钥对，私钥文件权限 `0600`）：

```sh
shardveil init
# 输出示例：
# Fingerprint : SHA256:OnYiR+ClDxRc++A/wvQhXY/Xg9rSyC6EouSR6wytvt0
# Public Line : shardveil-v1 ...
```

查看内置四档安全/性能模式（`ghost` / `balanced` / `resilient` / `turbo`）：

```sh
shardveil modes
```

双方核对 `SHA256:...` 指纹后，以 **Cloudflare R2（零出口费）+ AWS S3 + 阿里云 OSS** 三云多桶为例完成频道配置：

```sh
# 1. 创建主频道（Cloudflare R2 为主桶，开启 resilient 多云容灾模式与每分钟 32 MiB 流量护栏）
shardveil channel add ops \
  --provider r2 \
  --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket edge-r2 \
  --access-key "$R2_AK" --secret-key "$R2_SK" \
  --namespace edge/v2 \
  --peer "shardveil-v1 <PEER_PUBLIC_B64>" \
  --pin "SHA256:<PEER_PIN>" \
  --psk "optional-post-quantum-psk" \
  --mode resilient \
  --max-mb-per-min 32

# 2. 挂载第二与第三家云厂商桶（自动根据 --provider 生成官方区域 Endpoint）
shardveil channel add-bucket ops \
  --label aws-us --provider aws --region us-east-1 \
  --bucket edge-aws --access-key "$AWS_AK" --secret-key "$AWS_SK"

shardveil channel add-bucket ops \
  --label oss-hk --provider oss --region cn-hongkong \
  --bucket edge-oss --access-key "$OSS_AK" --secret-key "$OSS_SK"
```

也可以导出主频道配对 URI 给对端一键导入：

```sh
shardveil channel uri ops
# 对端执行：shardveil channel add ops --uri "shardveil://channel?..." --access-key "$R2_AK" --secret-key "$R2_SK"
```

> [!TIP]
> 如果你更希望完全私有化部署或离线本地测试，ShardVeil 也提供了可选的零知识 S3 协议服务端 **`shardveil-s3`**，详见 [shardveil-s3 协议服务端](/guide/s3-server)。

---

## 3. 发送加密消息、文件与查验 `.idex`

```sh
# 1. 发送加密文本（自动执行 U5SV1 -> AONT -> 内置字典 -> 条带交错 + 分片路由 + 动态 AIMD 限速 + .idex CAS）
shardveil send ops "hello multi-cloud shardveil"

# 2. 单次指定高隐蔽模式或平滑切换五魔术头（IDEX1 / U5SV1 / IDX5A / SV5MP / U5S2C）
shardveil send ops "high stealth drop" --mode ghost --magic U5S2C --note "rollout-v2"

# 3. 发送加密文件（内置 BLAKE3 端到端完整性校验）
shardveil send ops --file ./report.tar.gz

# 4. 接收并自动保存文件，或后台持续监听（基于 304 Not Modified 零流量轮询）
shardveil recv ops --out-dir ./received
shardveil watch ops --out-dir ./received

# 5. 查验远端 .idex 原子指针、模式、动态速率护栏与多云路由状态
shardveil inspect ops
```

---

## 4. 启动隐蔽流量代理（SOCKS5 + HTTP/HTTPS）与 SSH 隧道

代理与隧道场景默认使用 `--mode turbo`（最小 `256 B` 量子 + 跳过诱饵下行读，显著降低延迟与云出口费用）：

### A. 混合流量代理（SOCKS5 + HTTP/HTTPS `CONNECT`，远端 DNS 防泄露）

```sh
# 远端出口主机（可选 --block-private 拦截内网 IP）
shardveil proxy-server ops --mode turbo

# 本机混合监听端口（单端口自动识别 SOCKS5h 与 HTTP/HTTPS 代理，可选 --auth user:pass）
shardveil proxy-client ops --listen 127.0.0.1:10808 --mode turbo

# 立即代理任意浏览器 / CLI / Git 流量
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me
curl -x http://127.0.0.1:10808 https://ifconfig.me
```

### B. 固定目标 TCP-over-S3 隧道（如 SSH）

```sh
# 内网出口主机
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo

# 本地入口主机
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo

# 连接本地端口即可穿透多云 S3 桶直达内网 SSH
ssh -p 10022 user@127.0.0.1
```

一键生成当前操作系统的后台常驻服务配置（macOS LaunchAgent / Linux `systemd --user` / Windows WinSW XML）：

```sh
shardveil install-service ops --proxy-server
# 或固定 SSH 隧道：shardveil install-service ops --tunnel-target 127.0.0.1:22
```

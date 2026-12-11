---
title: "隐蔽流量代理（SOCKS5 + HTTP/HTTPS）"
description: "单端口混合 SOCKS5h + HTTP/HTTPS CONNECT 代理、远端 DNS 防泄露、帧合并与 SSRF 策略"
---
# 隐蔽流量代理（Mixed SOCKS5 + HTTP/HTTPS Proxy）与 SSH 隧道

除了面向固定单端口（如 SSH）的 `tunnel-server` / `tunnel-client`，ShardVeil 原生内置了**多路复用隐蔽流量代理**（`proxy-server` + `proxy-client`），可将任意浏览器、CLI、Git、Docker、系统代理流量经由**公有云 S3 对象存储桶**端到端加密转发至远端出口节点。

---

## 核心特性

- **单端口混合协议自动识别（Mixed Port）**：本地仅监听 1 个端口（默认 `127.0.0.1:10808`），根据连接首字节自动区分：
  - **SOCKS5（RFC 1928 / RFC 1929）**：完整支持 `CONNECT`（IPv4 / 域名 / IPv6）与可选用户名密码鉴权。
  - **HTTP / HTTPS 代理**：同时支持 `CONNECT host:port`（HTTPS / TLS / SSH-over-HTTP / WebSocket）与明文 HTTP 代理转发（自动剥离 `Proxy-Authorization` / `Proxy-Connection` 逐跳头）。
- **零本地 DNS 泄露（Remote DNS）**：使用 `socks5h://` 或 HTTP 代理时，目标域名原样经 `U5SV1 + AONT + 8真4诱饵分片` 送达远端 `proxy-server` 后再执行 DNS 解析，本地网络与中间人无法观测任何 DNS 查询。
- **多流合并打包（Frame Coalescing）**：20ms / 192 KiB 合并窗口将浏览器并发建立的多条 TCP 流合并进同一次 S3 分片提交，大幅降低 S3 请求次数与公有云流量费用。
- **独立命名空间不冲突**：代理使用 `<namespace>/proxy-c2s` 与 `<namespace>/proxy-s2c`，可与普通消息（`<namespace>`）和 SSH 隧道（`<namespace>/c2s`）共享同一通道同时运行。
- **出口访问控制与 SSRF 防护**：支持 `--auth user:pass` 本地常量时间鉴权，出口端支持 `--block-private`（解析后拦截回环、RFC1918 私网、链路本地与 CGNAT IP，防 DNS Rebinding）、`--allow-host` 白名单与 `--deny-host` 黑名单。

---

## 流量代理架构

```mermaid
flowchart LR
    Apps["浏览器 / curl / git / 系统代理\nSOCKS5h & HTTP/HTTPS"] --> PCli["本地 proxy-client\n127.0.0.1:10808\n(Mixed Port + 20ms 帧合并)"]
    PCli -->|"U5SV1 -> AONT -> Codebook -> 8+4 分片\n<ns>/proxy-c2s"| Cloud["公有云 S3 桶\n(R2 / AWS / OSS / COS / B2)"]
    Cloud -->|".idex CAS + AIMD 动态限速"| PSrv["远端 proxy-server\n(远端 DNS 解析 + SSRF/域名策略)"]
    PSrv -->|"HTTPS / API / 内网服务"| Dst["任意目标主机"]
    Dst --> PSrv
    PSrv -->|"<ns>/proxy-s2c"| Cloud
    Cloud --> PCli
```

---

## 快速上手（30 秒启动全协议流量代理）

### 1. 在远端出口主机启动 `proxy-server`

```sh
# 默认使用 turbo 模式（256B 最小量子 + 跳过诱饵下行读，延迟最低、最省流量费）
shardveil proxy-server ops

# 如仅允许访问公网（拦截内网/回环 IP，防 SSRF），加上 --block-private
shardveil proxy-server ops --block-private

# 可选按域名精确控制出口白名单 / 黑名单
shardveil proxy-server ops --block-private --allow-host "*.github.com" --allow-host "api.openai.com"
```

### 2. 在本机启动混合端口 `proxy-client`

```sh
# 单端口同时提供 SOCKS5 + HTTP/HTTPS 代理（默认 127.0.0.1:10808）
shardveil proxy-client ops --listen 127.0.0.1:10808

# 可选开启本地鉴权（同时作用于 SOCKS5 RFC 1929 与 HTTP Basic Proxy-Authorization）
shardveil proxy-client ops --listen 127.0.0.1:10808 --auth alice:strong-pass
```

### 3. 在终端、浏览器或系统代理中使用

```sh
# 方式 A：SOCKS5h（推荐，远端解析域名，零本地 DNS 泄露）
curl --socks5-hostname 127.0.0.1:10808 https://ifconfig.me
export ALL_PROXY=socks5h://127.0.0.1:10808

# 方式 B：HTTP / HTTPS 代理（兼容绝大多数 CLI、Git、Docker 与系统代理）
curl -x http://127.0.0.1:10808 https://ifconfig.me
export HTTPS_PROXY=http://127.0.0.1:10808 HTTP_PROXY=http://127.0.0.1:10808

# 带鉴权示例
curl --socks5-hostname 127.0.0.1:10808 --proxy-user alice:strong-pass https://ifconfig.me
curl -x http://alice:strong-pass@127.0.0.1:10808 https://ifconfig.me
```

> [!TIP]
> 在 **macOS 系统设置 → 网络 → 代理** 或浏览器插件（SwitchyOmega / ZeroOmega）中，将 **Web 代理 (HTTP)**、**安全 Web 代理 (HTTPS)** 或 **SOCKS 代理** 均指向 `127.0.0.1:10808` 即可透明接管应用流量。

---

## 模式取舍与费用建议

| 场景 | 推荐模式 | 推荐云桶 | 说明 |
| --- | --- | --- | --- |
| 日常网页 / API / CLI 代理 | `--mode turbo` *(默认)* | **Cloudflare R2**（零出口费） | 最小填充 `256 B` + 跳过诱饵读，交互延迟最低、无下行账单 |
| 严苛审查环境下的低频代理 | `--mode balanced` 或 `--mode ghost` | R2 + AWS S3 / OSS | 全量诱饵掩护读 + 统一填充量子 + 抖动限速，隐蔽性拉满 |
| 跨多云抗单云封禁/宕机代理 | `--mode resilient` | 3 家云桶横向分片 | 8 真 + 4 RS + 4 诱饵，任意一家云厂商失联不断连 |

配合 `--max-mb-per-min 32` 可在频道级别锁死 60 秒滑动流量预算上限，彻底杜绝大文件下载触发意外云账单。

---

## 流量代理 vs 静态 TCP 隧道（SSH）对比

| 能力 | `proxy-server` / `proxy-client` | `tunnel-server` / `tunnel-client` |
| --- | --- | --- |
| 目标地址 | **动态多目标**（每次连接由 SOCKS5/HTTP 指定） | 静态单目标（如 `--target 127.0.0.1:22`） |
| 支持协议 | **SOCKS5 (RFC 1928/1929) + HTTP/HTTPS `CONNECT` + 明文 HTTP** | 任意原始 TCP（SSH / RDP / Postgres / Redis） |
| 远端 DNS 解析 | 原生支持（零本地 DNS 泄露） | 仅解析 `--target` |
| 出口策略 | `--block-private` / `--allow-host` / `--deny-host` | 固定单一目标 |
| 后台常驻服务 | `shardveil install-service ops --proxy-server` | `shardveil install-service ops --tunnel-target 127.0.0.1:22` |

---

## 免 VPS：Cloudflare Workers + R2 双入口无服务器出口（`1A + 1B`）

如果你不想自购海外 VPS 运行 `proxy-server`，仓库内置了完整可本地 `wrangler dev` 实测、且支持一键部署到 **Cloudflare Free Plan（\$0/月）** 的双入口无服务器出口工程：[`workers/shardveil-cf-exit/`](https://github.com/m9rco/shardveil/tree/main/workers/shardveil-cf-exit)。

同一个 Worker 同时提供两套独立入口：

| 入口 | 传输路径 | 架构特点 | 本地 `wrangler dev` 实测 RTT | 适用场景 |
| --- | --- | --- | --- | --- |
| **1B · Direct WS Exit（推荐日常上网）** | `wss://<worker>/ws`（Bearer Token） | 无状态 Worker + `cloudflare:sockets` 1:1 TCP 隧道，零 Durable Object，10 万条免费流/天 | **22 ms**（64 KiB SHA-256 校验通过） | 浏览器、CLI、API 低延迟日常代理 |
| **1A · R2 S3 + Long-Poll（纯 S3 协议）** | `https://<worker>/<bucket>/...`（标准 SigV4 S3） | R2 落盘 + SQLite `ProxyExitDO` + `PUT .idex` 实时唤醒 + 15s `GET .idex` Long-Poll + 自动清理（桶内 `≤ 10` 对象） | **170 ms**（原版 `proxy-client` 零改动直连） | 网络仅放行标准 S3 REST API 或需统一 S3 通道模型 |

### 一键本地实测（`wrangler dev`）与一键部署

```sh
cd workers/shardveil-cf-exit
npm install

# 1. 本地全自动端到端实测（同时验证 1B WebSocket + 1A R2 S3 + 鉴权/伪装页，使用真实 Rust shardveil 二进制）
npm run test:e2e

# 2. 一键部署到 Cloudflare Workers Free Plan + R2（支持指定已有桶与一键绑定自定义域名，不修改仓库配置）
S3_BUCKET=your-r2-bucket CUSTOM_DOMAIN=sv.yourdomain.com ./deploy.sh
```

> **线上 Free Plan 实测（绑定自定义域名、国内零前置代理直连）**：Entry 1B 直连 Cloudflare Anycast 完成 `SOCKS5h` / `HTTP CONNECT` 全程 HTTPS 约 **`2.0–2.6 s`**（零 DO 消耗）；Entry 1A 原版客户端直通 HTTPS 且 R2 桶内严格封顶 **`20` 个对象**（双向各 `1 .idex + 9` 滑动对象）。

### 客户端接入命令

```sh
# 入口 1B（推荐日常低延迟上网）：
shardveil proxy-client \
  --cf-worker "wss://<your-worker-or-custom-domain>/ws" \
  --worker-token "$SHARDVEIL_WORKER_TOKEN" \
  --listen 127.0.0.1:10808

# 入口 1A（原版 S3 协议客户端零改动直连，使用 --mode direct --no-encrypt）：
shardveil channel add cf-exit \
  --provider custom --endpoint "https://<your-worker-or-custom-domain>" \
  --bucket shardveil-r2 --region auto \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --peer "shardveil-v1 <WORKER_PUB>" --mode direct --no-encrypt
shardveil proxy-client cf-exit --listen 127.0.0.1:10809
```

> [!NOTE]
> - **安全边界**：无服务器出口模式中，代理出口位于 Cloudflare 边缘节点（而非你的私密服务器）；目标 HTTPS 站点仍由 TLS 端到端保护。
> - **平台限制**：`cloudflare:sockets` 仅支持 TCP（不含 UDP/SMTP 25），且默认限制直连 Cloudflare 自家 CDN IP（可按需配置 `FALLBACK_PROXY_IP` 回退）；若 `*.workers.dev` 受限，建议在 Cloudflare Dashboard 绑定自定义二级域名。

---

## 跨平台桌面客户端（Windows / macOS / Linux）与 Entry 1C（`SS-over-WS`）

### 1. 纯 Rust 跨平台桌面控制面板（`shardveil-desktop` / `shardveil ui`）

安装脚本默认附带独立轻量桌面程序 **`shardveil-desktop`**（也可以通过 `shardveil ui` 启动），零 C / WebView2 / X11 运行时依赖，自动打开本地控制面板 `http://127.0.0.1:10888`：

```sh
# 方式 A：直接运行独立桌面二进制（Windows 双击 shardveil-desktop.exe 即可）
shardveil-desktop

# 方式 B：通过主 CLI 启动（支持 --no-browser 与 --auto-connect）
shardveil ui --ui-listen 127.0.0.1:10888
```

核心能力：
- **三入口统一面板**：一键切换 **Entry 1C (`SS-over-WS`)**、**Entry 1B (`Worker Direct WS`)** 与 **Entry 1A (`R2 / S3 通道`)**；
- **一键接管 / 恢复系统代理**：原生支持 **macOS (`networksetup`)**、**Windows 注册表 (`Internet Settings`)** 与 **Linux (`gsettings`)**，断开连接或 `Ctrl+C` 退出时自动还原系统代理设置；
- **离线 SVG 二维码与实时探测**：离线生成标准 `ss://` 二维码（零外网请求），一键复制 Clash YAML / Sing-box JSON，并内置 `/_shardveil/healthz` 延迟与出口 IP 实测。

### 2. 标准 Shadowsocks-over-WS（Entry 1C · `aes-256-gcm` + `v2ray-plugin`）

ShardVeil 原生实现了与 **Shadowrocket / Stash / Surge / Clash Meta / Sing-box / v2rayN** 逐字节互通的标准 Shadowsocks AEAD (`aes-256-gcm`) over WebSocket 协议（SIP002 / SIP003），客户端与自建出口端开箱即用：

```sh
# 1. 在自有服务器运行单二进制 Entry 1C 出口（前置 Caddy/Nginx TLS 提供 wss://<your-domain>/ss）
shardveil ss-server \
  --listen 127.0.0.1:8443 \
  --path /ss \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --block-private

# 2. 使用 Rust 客户端接入 Entry 1C（本地同时提供 SOCKS5h + HTTP/HTTPS 代理）
shardveil proxy-client \
  --ss-ws "wss://your-node.example.com/ss" \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --listen 127.0.0.1:10808

# 3. 一键导出标准 ss:// 链接、Clash YAML 与 Sing-box JSON（供手机端扫码）
shardveil ss-export \
  --ss-ws "wss://your-node.example.com/ss" \
  --ss-password "$SHARDVEIL_SS_PASSWORD" \
  --tag "ShardVeil-1C"
```

> [!WARNING]
> **Cloudflare 托管 Workers 反滥用实测提醒**：虽然 `workers/shardveil-cf-exit` 内置了 Entry 1C 代码且在本地 `wrangler dev` 实测仅 `22 ms`（64 KiB SHA-256 完整通过），但实测部署到 Cloudflare 官方托管 Workers 时，包含 Shadowsocks / `v2ray-plugin` 特征的脚本会触发 Cloudflare 自动扫描拦截（返回 `1101` / `522`）。因此在 **Cloudflare Free Plan 线上环境请使用 Entry 1B (`/ws`) 或 Entry 1A (R2 S3)**；如需运行标准 `ss://` 路径，推荐使用上述自建 **`shardveil ss-server` + Caddy/Nginx TLS**。


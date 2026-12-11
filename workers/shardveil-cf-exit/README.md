# ShardVeil Cloudflare Workers + R2 Serverless Exit (`1A + 1B + 1C`)

在 **Cloudflare Workers Free Plan（\$0/月）+ R2（10 GB 免费）** 上运行的无服务器代理出口，单工程内置三套协议入口（`1B` / `1A` 面向 Cloudflare 线上部署，`1C` 面向本地 `wrangler dev` / 自托管运行时 / 自建 `shardveil ss-server`）：

| 入口 | 路径 / 协议 | 客户端命令 | 架构与特点 | 本地 RTT | 适用部署环境 |
| --- | --- | --- | --- | --- | --- |
| **1B · Direct WS Exit（Cloudflare 线上推荐）** | `/ws`（HTTPS + WebSocket + Bearer Token） | `shardveil proxy-client --cf-worker wss://.../ws --worker-token ...` 或 `shardveil-desktop` | 无状态 Worker + `cloudflare:sockets` 1:1 TCP 隧道，支持 **0-RTT 首包早传**，零 Durable Object | **22–28 ms** | **Cloudflare Free Plan 线上直连**（10 万连接/天） |
| **1A · R2 S3 + Long-Poll（纯 S3 协议）** | `/<S3_BUCKET>/...`（标准 AWS SigV4 Path-Style S3） | 原版 `shardveil proxy-client <channel>`（`--mode direct --no-encrypt`） | R2 落盘 + SQLite `ProxyExitDO` + `PUT .idex` 实时唤醒 + `GET .idex` 15 秒 Long-Poll + 自动清理旧 epoch（桶内恒定 `≤ 10` 对象） | **170 ms** | **Cloudflare Free Plan + R2 线上直连** |
| **1C · SS-over-WS (`aes-256-gcm` + `v2ray-plugin`)** | `/ss`（标准 SIP002/SIP003 Shadowsocks AEAD over WebSocket） | `shardveil proxy-client --ss-ws ...`、`shardveil-desktop`、Shadowrocket / Stash / Clash / v2rayN | 标准 `EVP_BytesToKey` + `HKDF-SHA1` + `AES-256-GCM` 分块流式加密，错误密码静默丢弃 | **22 ms**（64 KiB SHA-256 通过） | **本地 `wrangler dev` / 自建运行时**（线上生产请改用自建 `shardveil ss-server`，见下方告警） |
| **伪装首页 / 探活** | `/` · `/_shardveil/healthz` · `/_shardveil/identity` | 浏览器访问 `/` 返回静态伪装页 | 未鉴权访问完全隐藏代理入口 | — | 全环境 |

> [!WARNING]
> **Cloudflare 托管 Workers 平台策略实测提示（Entry 1C `SS-over-WS`）**：实测表明，将包含 Shadowsocks / `v2ray-plugin` 代码路径的脚本部署到 Cloudflare 官方托管 Workers 后，会触发 Cloudflare 自动反滥用扫描，导致 `*.workers.dev` 返回 `HTTP 500 (error code: 1101)`、自定义域名返回 `HTTP 522`（且在 isolate 执行前即被拦截）。
> - 在 **Cloudflare Free Plan 线上部署**时，请使用 **Entry 1B（`/ws`）** 与 **Entry 1A（R2 S3）**。
> - 如需在生产环境使用标准 **`ss://` + `v2ray-plugin`（Shadowrocket / Clash / v2rayN 免签扫码）**，请使用单二进制自建出口 `shardveil ss-server --listen 127.0.0.1:8443 --path /ss --ss-password "<PASS>" --block-private` 并前置 Caddy/Nginx TLS（无需 Cloudflare Workers）。

> **安全边界说明**：Entry 1A/1B/1C 的出口节点位于 Worker 或自建出口主机，目标 HTTPS 站点仍由外层 TLS 端到端保护；Entry 1A 在私有 R2 桶内部使用 `--mode direct --no-encrypt`（免除 Worker CPU 预算消耗），所有 S3 请求均受 **AWS4-HMAC-SHA256 SigV4** 强鉴权保护。

---

## 1. 本地 `wrangler dev` 启动与双入口实测

```bash
cd workers/shardveil-cf-exit
npm install
npm run typecheck

# 一键运行全自动本地端到端实测（同时实测 1A R2 S3 + 1B WebSocket，使用真实 Rust shardveil 二进制）
npm run test:e2e
```

也可以手动启动本地开发服务：

```bash
cp .dev.vars.example .dev.vars
# 按需填入你本机 `shardveil fingerprint` 输出的 Public Line 到 CLIENT_PEER_IDENTITY
npm run dev
# Worker 监听 http://127.0.0.1:8787
```

---

## 2. 一键部署到 Cloudflare（\$0 Free Plan）

只需登录一次 Cloudflare 账号并执行 `./deploy.sh`（支持通过环境变量直接指定已有 R2 桶与 Cloudflare 托管的自定义域名）：

```bash
cd workers/shardveil-cf-exit

# 方式 A：默认部署（自动建桶 shardveil-r2，使用 *.workers.dev）
./deploy.sh

# 方式 B：复用已有 R2 桶并一键绑定自定义域名（推荐：规避 *.workers.dev 受限，直连免前置代理）
S3_BUCKET=your-r2-bucket CUSTOM_DOMAIN=sv.yourdomain.com ./deploy.sh
```

脚本会自动完成：
1. 检查并引导 `wrangler login`；
2. 创建或复用指定 R2 桶（默认 `shardveil-r2`），并生成 gitignored `.wrangler.deploy.toml`（不污染仓库内 `wrangler.toml`）；
3. 若传入 `CUSTOM_DOMAIN`，自动写入 `routes = [{ pattern = "...", custom_domain = true }]`，部署同时完成域名解析与 TLS 证书签发；
4. 自动生成并保存强随机 `S3_ACCESS_KEY` / `S3_SECRET_KEY` / `WORKER_TOKEN` / `WORKER_MASTER_SEED_B64` 到 `.deploy-credentials.env`（`chmod 600`，已 gitignore）；
5. 自动读取本机 `shardveil fingerprint` 作为 `CLIENT_PEER_IDENTITY`；
6. 通过 `wrangler deploy` 部署 Worker + SQLite `ProxyExitDO`，并通过 `wrangler secret put` 安全上传全部密钥；
7. 拉取 Worker 公钥并打印 **Entry 1B 与 Entry 1A 可直接复制执行的完整命令**。

> **Cloudflare Free Plan 线上实测结论（绑定自定义域名、零前置代理直连）**：
> - **Entry 1B（`/ws`）**：国内零前置代理直连 Cloudflare Anycast 边缘，`SOCKS5h` / `HTTP CONNECT` 完整 TLS 往返约 **`2.0–2.6 s`**（`/_shardveil/healthz` 仅 `0.65 s`），零 Durable Object 费用。
> - **Entry 1A（R2 S3 + SQLite `ProxyExitDO` + Long-Poll）**：原版 `shardveil proxy-client` 零改动直通 HTTPS 出口，多轮请求后 R2 桶内精确封顶 **`20` 个对象**（`proxy-c2s` 与 `proxy-s2c` 各 `1 .idex + 9` 对象），绝不膨胀。

---

## 3. 配置项参考（`wrangler.toml` & Secrets）

| 变量 / Secret | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `S3_ACCESS_KEY` | Secret | 自动生成 | Entry 1A S3 SigV4 Access Key |
| `S3_SECRET_KEY` | Secret | 自动生成 | Entry 1A S3 SigV4 Secret Key |
| `WORKER_TOKEN` | Secret | 自动生成 | Entry 1B `/ws` 与 `/_shardveil/identity` 的 Bearer Token |
| `SS_PASSWORD` | Secret | 可选 / 自动生成 | Entry 1C `/ss` Shadowsocks AEAD (`aes-256-gcm`) 密码（仅在设置该 Secret 时启用 `/ss`） |
| `SS_WS_PATH` | Var | `/ss` | Entry 1C WebSocket 路径 |
| `WORKER_MASTER_SEED_B64` | Secret | 自动生成 | 32 字节 Base64 种子，用于派生 Worker 的 Ed25519/X25519 身份（Entry 1A） |
| `CLIENT_PEER_IDENTITY` | Secret | 本机公钥 | 客户端 `shardveil fingerprint` 的 `shardveil-v1 ...` 公钥行（Entry 1A） |
| `S3_BUCKET` | Var | `shardveil-r2` | Path-Style S3 路径前缀（与 R2 桶名对应） |
| `CHANNEL_ID` | Var | `cf-exit` | Entry 1A 通道名称（须与 `shardveil channel add <name>` 一致） |
| `LONG_POLL_MS` | Var | `15000` | Entry 1A `GET proxy-s2c/.idex` Long-Poll 挂起上限（毫秒，最大 25000） |
| `BLOCK_PRIVATE` | Var | `true` | 禁止连接私网/回环 IP（防 SSRF）；本地自测时可临时设为 `false` |
| `ALLOW_HOSTS` / `DENY_HOSTS` | Var | 空 | 逗号分隔域名白/黑名单（支持 `*.example.com`） |
| `FALLBACK_PROXY_IP` | Var | 空 | 可选：当 `cloudflare:sockets` 拒绝直连 Cloudflare 自家 CDN IP 时自动回退的 `host[:port]` |

---

## 4. 平台已知限制与建议

1. **自定义域名**：部分网络环境会阻断 `*.workers.dev`，建议在 Cloudflare Dashboard → Workers → Settings → Domains & Routes 绑定自己的二级域名（例如 `exit.yourdomain.com`）。
2. **Cloudflare 自家 CDN 站点**：Cloudflare Workers 的 `connect()` 默认禁止直连指向 Cloudflare 自身代理 IP 的网站；如有需要，可填入 `FALLBACK_PROXY_IP` 触发自动回退。
3. **仅 TCP、不含 UDP / SMTP 25**：`cloudflare:sockets` 仅支持 TCP 且禁止 25 端口，适用于浏览器、HTTPS、SSH、Git、API 等绝大多数代理场景。

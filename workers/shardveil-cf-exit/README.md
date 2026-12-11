# ShardVeil Cloudflare Workers + R2 Dual-Entry Serverless Exit (`1A + 1B`)

在 **Cloudflare Workers Free Plan（\$0/月）+ R2（10 GB 免费）** 上运行的无服务器代理出口，单 Worker 同时提供两套独立入口，**不需要任何自购 VPS**：

| 入口 | 路径 / 协议 | 客户端命令 | 架构与特点 | 典型 RTT | 免费额度 |
| --- | --- | --- | --- | --- | --- |
| **1B · Direct WS Exit（推荐日常上网）** | `/ws`（HTTPS + WebSocket + Bearer Token） | `shardveil proxy-client --cf-worker wss://.../ws --worker-token ...` | 无状态 Worker + `cloudflare:sockets` 1:1 TCP 隧道，支持 **0-RTT 首包早传**，零 Durable Object | **30–80 ms** | 10 万条 TCP 连接 / 天 |
| **1A · R2 S3 + Long-Poll（纯 S3 协议）** | `/<S3_BUCKET>/...`（标准 AWS SigV4 Path-Style S3） | 原版 `shardveil proxy-client <channel>`（`--mode direct --no-encrypt`） | R2 落盘 + SQLite `ProxyExitDO` + `PUT .idex` 实时唤醒 + `GET .idex` 15 秒 Long-Poll + 自动清理旧 epoch（桶内恒定 `≤ 10` 对象） | **80–180 ms** | 10 万请求 / 天（待机约 5.7k/天） |
| **伪装首页 / 探活** | `/` · `/_shardveil/healthz` · `/_shardveil/identity` | 浏览器访问 `/` 返回静态伪装页 | 未鉴权访问完全隐藏代理入口 | — | — |

> **安全边界说明**：Entry 1A/1B 的出口节点是 Cloudflare Worker，因此出口 TLS 由外层 HTTPS / 目标站 TLS 端到端保护；Entry 1A 在私有 R2 桶内部使用 `--mode direct --no-encrypt`（免除 Worker CPU 预算消耗），所有 S3 请求均受 **AWS4-HMAC-SHA256 SigV4** 强鉴权保护。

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

只需登录一次 Cloudflare 账号并执行 `./deploy.sh`：

```bash
cd workers/shardveil-cf-exit
./deploy.sh
```

脚本会自动完成：
1. 检查并引导 `wrangler login`；
2. 创建 R2 桶 `shardveil-r2`（已存在则自动复用）；
3. 自动生成并保存强随机 `S3_ACCESS_KEY` / `S3_SECRET_KEY` / `WORKER_TOKEN` / `WORKER_MASTER_SEED_B64` 到 `.deploy-credentials.env`（`chmod 600`，已 gitignore）；
4. 自动读取本机 `shardveil fingerprint` 作为 `CLIENT_PEER_IDENTITY`；
5. 通过 `wrangler deploy` 部署 Worker + SQLite `ProxyExitDO`，并通过 `wrangler secret put` 安全上传全部密钥；
6. 拉取 Worker 公钥并打印 **Entry 1B 与 Entry 1A 可直接复制执行的完整命令**。

---

## 3. 配置项参考（`wrangler.toml` & Secrets）

| 变量 / Secret | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `S3_ACCESS_KEY` | Secret | 自动生成 | Entry 1A S3 SigV4 Access Key |
| `S3_SECRET_KEY` | Secret | 自动生成 | Entry 1A S3 SigV4 Secret Key |
| `WORKER_TOKEN` | Secret | 自动生成 | Entry 1B `/ws` 与 `/_shardveil/identity` 的 Bearer Token |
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

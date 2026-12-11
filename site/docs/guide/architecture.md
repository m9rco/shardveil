---
title: "系统架构与威胁模型"
description: "零知识多云 S3 架构、抗截获/抗回滚/抗流量分析/防 DNS 泄露威胁模型"
---
# 系统架构与威胁模型

## 总体架构

ShardVeil 是一个构建在标准 Amazon S3 REST API 之上的**零知识端到端隐蔽加密通信协议、混合流量代理（SOCKS5 + HTTP/HTTPS）与 TCP 隧道系统**。它不依赖长连接 WebSocket 或自建专有协议中转，**默认直接复用公有云对象存储桶**（Cloudflare R2、AWS S3、阿里云 OSS、腾讯云 COS、Backblaze B2），通过固定数量伪装分片与条件 CAS 原子指针 `.idex` 实现点对点零知识通信。

```text
                     ┌────────────────────────────────────────────────────────┐
                     │          零知识多云 S3 中继层（默认免自建）               │
                     │  默认：Cloudflare R2 / AWS S3 / OSS / COS / B2         │
                     │  可选附加：自建 shardveil-s3 零知识服务端                │
                     │                                                        │
                     │  • 标准 AWS SigV4（Header + Presigned Query）          │
                     │  • 多云横向分片路由（KeyedSpread 角色均衡）              │
                     │  • 条件 CAS 原子写（If-Match / If-None-Match）          │
                     │  • 可选 RS(K+P) 纠删容灾 + .idex 跨云镜像               │
                     └───────────────▲────────────────────────┬───────────────┘
                                     │ 标准 HTTPS / S3        │ 标准 HTTPS / S3
                                     │ (AIMD + 乱序抖动)       │ (AIMD + 诱饵掩护读)
                 ┌───────────────────┴──────────┐  ┌──────────┴───────────────────┐
                 │  对端 A（shardveil CLI 或     │  │  对端 B（shardveil CLI 或     │
                 │   iOS / macOS 原生伴侣端）    │  │   iOS / macOS 原生伴侣端）    │
                 │  • Ed25519 + X25519 身份     │  │  • Ed25519 + X25519 身份     │
                 │  • U5SV1 双层认证加密        │  │  • 五魔术头 .idex 兼容读      │
                 │  • AONT 全有或全无变换       │  │  • 防回滚哈希链校验           │
                 │  • 混合字典 + 8真4诱饵分片    │  │  • 诱饵完整性入侵告警         │
                 │  • 动态 AIMD 与费用护栏      │  │  • AONT 逆变换 + U5SV1 验签   │
                 │  • 消息 / 文件 / 流量代理 / SSH│  │  • 消息 / 文件 / 流量代理 / SSH│
                 └──────────────────────────────┘  └──────────────────────────────┘
```

## 仓库核心组件

| 组件 | 产物 / 角色 | 职责 |
| --- | --- | --- |
| `crates/shardveil-core` | Rust 核心协议库 | 身份密钥与 `shardveil://` 配对 URI、`U5SV1` 双层 AEAD、`AONT`、内置/自定义混合组装 `Codebook`、条带交错、可选 GF(2⁸) Reed-Solomon、8 真 4 诱饵 `(N-1)` 分片合成、多桶 `BucketRouter`、五魔术头 `.idex`、动态 AIMD 速率与 60s 流量护栏、AWS SigV4、`S3Client` 与 `ShardVeilChannel`。 |
| `crates/shardveil-agent` | `shardveil` CLI / 守护进程 | 公有云厂商预设（`r2`/`aws`/`oss`/`cos`/`b2`/`custom`）、通道配对、四档运行模式（`ghost`/`balanced`/`resilient`/`turbo`）、加密消息/文件、持续监听 `watch`、`.idex` 查验、字典管理、性能压测 `bench`、**混合 SOCKS5 + HTTP/HTTPS 隐蔽流量代理（`proxy-server`/`proxy-client`）**、固定目标 TCP/SSH 隧道（`tunnel-server`/`tunnel-client`）以及系统后台服务安装。 |
| `apple/ShardVeilKit` & `apple/ShardVeilApp` | iOS 17+ / macOS 14+ 原生伴侣端 | 零 FFI 纯 Swift + Apple `CryptoKit` 完整实现（与 Rust 100% 字节级互通）、Keychain 密钥持久化、多云 P2P 通道管理、`shardveil://` 深链与实时 `.idex` 检查器。 |
| `crates/shardveil-s3` *（可选附加）* | `shardveil-s3` 服务端 | 可选自建零知识 S3 协议服务端（`axum` + `tokio`），面向离线/内网/纯内存无痕场景：完整 SigV4 鉴权、Path/VHost 路由、原子重命名 `FsStore` 与纯内存 `MemStore`、条件 CAS、Multipart 全生命周期、Range 读、批量 XML 删除与 TTL 清理。 |

## 威胁模型与安全保证

### 1. 零知识公有云厂商 / 诚实但好奇的中继
任何云厂商桶（或可选自建 `shardveil-s3`）仅能观测到：
- 由混合组装字典生成的拟真 S3 对象路径与常见 MIME 类型。
- 每次提交固定数量的 `N - 1 = 12`（或 RS 模式 `16`）个等长二进制对象，自带容器头尾与双射 S-Box 混淆。
- 单个经 `ChaCha20-Poly1305` 加密的 `.idex` 原子指针。

云端不持有任何通道密钥、分片调度密钥、AONT 或 `U5SV1` 密钥，全程零知识。

### 2. 中间人部分截获 & 单云沦陷防御
- **抗部分截获**：即便攻击者截获 **7 / 8 个真实分片**（87.5% 密文），由于缺少任意 1 字节都无法计算 `BLAKE3(C)` 还原 `AONT` 包密钥 `K_pkg`，攻击者获得 **0 bit** 明文与内层头部信息。
- **抗单云沦陷**：三云 `resilient` 模式（`8 真 + 4 RS + 4 诱饵`）经 `KeyedSpread` 路由后，每家云厂商至多仅见 **4 个编码片 `< K = 8`**，单云全盘泄露亦无法解包。

### 3. 主动篡改与回滚防御
- **分片篡改检测**：由字典 8 字节尾部 MAC、`.idex` 的 `shard_root_hash`、`AONT` 魔术头以及 `U5SV1` 双层 AEAD + Ed25519 内层签名四重独立校验。
- **诱饵篡改告警**：诱饵由 `schedule_key` 确定性派生；开启诱饵掩护读（`fetch_decoys = true`）时，篡改诱饵片会直接触发入侵错误告警。
- **防 `.idex` 回滚与重放**：每个 `.idex` 嵌入前序原文哈希 `prev_idex_hash = BLAKE3(prev_raw_idex)` 与严格递增的 `epoch` / `generation`。
- **并发写冲突无锁自愈**：`.idex` 提交采用 S3 条件写 `If-Match` / `If-None-Match: *`，竞争失败的写端会自动清理草稿分片、重新拉取最新 `.idex` 并推进 `epoch` 重试。

### 4. 流量分析、时序关联与 DNS 泄露防护
- **固定 `N - 1` 扇出与统一大小量子**：短消息与大数据块均对齐至统一填充量子（`ghost` 16 KiB、`balanced`/`resilient` 4 KiB、`turbo` 256 B）。
- **诱饵掩护读与随机抖动**：`ghost`/`balanced`/`resilient` 乱序并发拉取含诱饵在内的全部分片，叠加片间抖动与提交静默抖动，抹平访问日志与突发特征。
- **流量代理零本地 DNS 泄露**：`proxy-client` 将域名原样封装发往远端 `proxy-server` 统一解析，本地不发出任何明文 DNS 请求，并支持出口 `--block-private` 防 DNS Rebinding SSRF。

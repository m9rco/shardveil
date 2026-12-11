---
title: "模式选择与动态速率/成本控制"
description: "ghost / balanced / resilient / turbo 安全与性能取舍、AIMD 防限流与 60s 流量护栏"
---
# 模式选择、弹性分片、私有桶免加密与动态速率控制

在云对象存储中继场景下，**隐蔽性/安全性**、**传输延迟/吞吐**与**公有云 S3 账单成本**构成经典的不可能三角。ShardVeil 不强迫单一折中方案，而是提供 **六档运行模式（`--mode`）**、**任意可调分片数（`--real-shards` / `--rs-parity` / `--decoy-shards`）**、**私有桶免加密开关（`--no-encrypt`）** 以及每桶独立的 **动态 AIMD 速率/流量护栏引擎**。

---

## 1. 六档模式对比（从默认无分片到极致隐蔽）

可随时在终端运行 `shardveil modes` 查看内置参数表：

| 模式 (`--mode`) | 分片布局 (`K+P+D`) | 填充量子 | 并发数 | 桶内上限 (`U5SV1`/`SV5MP`) | 动态 AIMD 速率 | 60s 流量护栏 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **`direct`** *(默认)* | `1 + 0 + 0` (`1`) | `0 B` | `6` | `2` / `10` | `4..96 req/s` | `128 MiB/min` | **默认推荐**：无分片、极低延迟与最少 S3 请求，适合私有云代理/隧道（可配 `--no-encrypt`） |
| **`lite`** | `2 + 0 + 1` (`3`) | `256 B` | `6` | `4` / `28` | `4..96 req/s` | `128 MiB/min` | **少量分片**：开启 AONT 防半截获 + 1 诱饵，请求数仅 `8+4` 的 1/4 |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | `13` / `109` | `4..96 req/s` | `128 MiB/min` | **高速 8+4**：256 B 量子 + 跳过诱饵 GET（省 33% 下行） |
| **`balanced`** | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | `13` / `109` | `2..32 req/s` | `32 MiB/min` | **经典隐蔽**：4 KiB 填充 + 全诱饵掩护读，均衡抗流量分析 |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | `17` / `145` | `2..40 req/s` | `64 MiB/min` | **多云容灾**：3 家云桶横向分散，整云宕机无损自愈 |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | `13` / `109` | `1..8 req/s` | `8 MiB/min` | **极致隐蔽**：16 KiB 统一填充 + 强抖动，隐藏一切包长与突发特征 |

### 自由调整分片数 & 私有桶免加密（`--no-encrypt`）

- **任意调整分片**：创建频道或单次发送时均可覆盖 `--real-shards K`（`>= 1`，`1` 即不分片）、`--rs-parity P`（`>= 0`）、`--decoy-shards D`（`>= 0`）。接收端会从 `.idex` 元数据自动识别该 epoch 的分片几何，无需重新配对。
- **私有桶可选不加密（`--no-encrypt` / `--encryption none`）**：当你的云桶已配置「**私有读写（Private ACL，匿名访问返回 HTTP 403）**」并仅信任云 IAM + HTTPS 时，可在双端显式启用 `--no-encrypt`：
  - 跳过 `U5SV1` 双层 AEAD、`AONT`、字典 S-Box 混洗与 `.idex` 加密，本地 CPU 吞吐飙升至 `> 1.4 GB/s`，`1+0+0` 线缆放大率低至 **`1.00x`**，对象内容与 `.idex` JSON 直接可读。
  - **严格防降级保护**：默认加密频道（`--encryption u5sv1`）会**硬拒绝**任何明文 `.idex` 或 `suite=0x00` 提交，防止公共桶降级注入攻击。

```sh
# 1. 默认无分片 + 端到端加密（direct 1+0+0）
shardveil channel add ops --provider cos --region ap-shanghai --bucket my-private-bucket ...

# 2. 私有桶免加密 + 无分片（最低延迟与 1.00x 线缆比）
shardveil channel add fast --provider cos --region ap-shanghai --bucket my-private-bucket ... --no-encrypt

# 3. 少量自定义分片（例如 3 真 + 1 诱饵）
shardveil channel add mini --provider cos ... --real-shards 3 --decoy-shards 1

# 4. 单次按需覆盖分片或模式（不修改频道默认配置）
shardveil send ops "small sharded drop" --mode lite
shardveil send ops "urgent stealth drop" --mode ghost
```

---

## 2. 动态 AIMD 速率控制与防限流机制

公有云 S3（如 AWS S3、Cloudflare R2、OSS、COS、B2）对单前缀高并发突发有严格限流，硬编码固定并发极易触发 `429 TooManyRequests` 或 `503 SlowDown`。

ShardVeil 为**每个云桶维护独立的动态 AIMD（加性增 / 乘性减）控制器**：

```mermaid
flowchart LR
    REQ["待发 S3 请求"] --> GUARD["1. 60s 滑动字节预算检查\n(--max-mb-per-min)"]
    GUARD --> SLOT["2. AIMD 令牌间隔平滑\n(current_rps)"]
    SLOT --> S3["云厂商 S3 API"]
    S3 -->|"2xx 且低 RTT"| INC["加性增: rps += step\n(上限 max_rps)"]
    S3 -->|"RTT 超水位线"| SOFT["预防退避: rps *= 0.85"]
    S3 -->|"429 / 503 限流"| DEC["乘性减: rps *= 0.5\n遵守 Retry-After 冷却"]
```

- **多桶故障隔离**：在多云路由下，每个桶拥有独立的 `DynamicRateController`。若 AWS S3 突发限流，仅 AWS 桶自动降速，Cloudflare R2 与 OSS 不受拖累。
- **60 秒滑动字节预算护栏（`--max-mb-per-min`）**：实时统计近 60 秒 PUT + GET 累计字节数，接近预算上限时自动平滑等待窗口释放，杜绝异常脚本或大文件循环造成天价云账单（设 `--max-mb-per-min 0` 可关闭预算上限）。
- **零流量 `304 Not Modified` 轮询**：`watch` 与隧道空闲轮询 `.idex` 时自动携带 `If-None-Match: <last_etag>`，无新消息时云端返回零正文 `304`，配合自适应指数退避，将空闲成本压至趋近于零。

自定义动态速率上限示例：

```sh
shardveil channel add ops \
  --provider aws --region ap-northeast-1 --bucket edge-jp \
  --access-key "$AWS_AK" --secret-key "$AWS_SK" \
  --peer "shardveil-v1 <PEER_PUB>" \
  --mode balanced \
  --max-rps 12 \
  --max-mb-per-min 16
```

---

## 3. 多云厂商预设（默认非自建）

ShardVeil 默认面向不同公有云对象存储，内置常见云厂商预设（`--provider`），自动填充默认区域、官方 Endpoint 与 Path-Style / Virtual-Host-Style 规范：

| `--provider` | 云厂商 | 默认 Region | URL 风格 | 成本提示 |
| --- | --- | --- | --- | --- |
| `r2` | **Cloudflare R2** | `auto` | Path-Style | **推荐作为主桶**：零公网出口流量费（Egress = \$0） |
| `aws` | **Amazon S3** | `us-east-1` | Virtual-Host-Style | 自动合成 `https://s3.<region>.amazonaws.com` |
| `oss` | **阿里云 OSS** | `cn-hongkong` | Virtual-Host-Style | 自动合成 `https://oss-<region>.aliyuncs.com` |
| `cos` | **腾讯云 COS** | `ap-singapore` | Virtual-Host-Style | 自动合成 `https://cos.<region>.myqcloud.com` |
| `b2` | **Backblaze B2** | `us-west-004` | Path-Style | 自动合成 `https://s3.<region>.backblazeb2.com`，低廉出口费 |
| `custom` | **MinIO / 自建 `shardveil-s3`** | `us-east-1` | Path-Style | 需配合 `--endpoint`，可选私有化/内网部署 |

---

## 4. 真实公有云 Benchmark（单云 · 腾讯云 COS 私有桶 `ap-shanghai`）

以下为 `--release` 版本在**单个腾讯云 COS 私有桶（`ap-shanghai`，匿名访问返回 `HTTP 403`，虚拟主机风格 + SigV4 + TLS Keep-Alive，默认开启过期分片自动清理，不可压缩随机载荷）**的实测基准（复现工具：`crates/shardveil-core/examples/s3_bench.rs`）：

### 全档模式与加密对比（`1 KiB` 不可压缩随机载荷）

| 配置 | 加密 | 分片布局 | 单片大小 | Send P50 / Avg | Recv P50 / Avg | 单次总传输 |
| --- | --- | --- | --- | --- | --- | --- |
| **`direct --no-encrypt`** | `none` | `1+0+0` | `1,109 B` | **273 ms** / 264 ms | **143 ms** / 144 ms | **`1.1 KiB`** |
| **`direct`** *(默认)* | `u5sv1` | `1+0+0` | `1,392 B` | **261 ms** / 291 ms | **134 ms** / 127 ms | **`1.4 KiB`** |
| **`lite`** | `u5sv1` | `2+0+1` | `736 B` | **306 ms** / 333 ms | **131 ms** / 134 ms | `2.2 KiB` |
| **`turbo`** | `u5sv1` | `8+0+4` | `288 B` | **414 ms** / 385 ms | **215 ms** / 228 ms | `3.4 KiB` |
| **`balanced`** | `u5sv1` | `8+0+4` | `4,128 B` | **726 ms** / 750 ms | **513 ms** / 506 ms | `48.4 KiB` |
| **`resilient`** | `u5sv1` | `8+4+4` | `4,128 B` | **767 ms** / 751 ms | **557 ms** / 558 ms | `64.5 KiB` |
| **`ghost`** | `u5sv1` | `8+0+4` | `16,416 B` | **2,123 ms** / 2,112 ms | **1,794 ms** / 1,763 ms | `192.4 KiB` |

### 吞吐扩展与有界对象数实测（私有 COS 桶）

| 配置 | 明文载荷 | Send Avg | Recv Avg | 有效上行 | 有效下行 | 线缆放大率 |
| --- | --- | --- | --- | --- | --- | --- |
| `direct --no-encrypt` | `256 KiB` | `414 ms` | `169 ms` | `618.0 KiB/s` | **`1.48 MiB/s`** | **`1.00x`** |
| `direct --no-encrypt` | `1 MiB` | `491 ms` | `365 ms` | **`2.04 MiB/s`** | **`2.74 MiB/s`** | **`1.00x`** |
| `direct` *(默认)* | `1 MiB` | `572 ms` | `246 ms` | **`1.75 MiB/s`** | **`4.06 MiB/s`** | **`1.00x`** |
| `lite` (`2+0+1`) | `1 MiB` | `512 ms` | `227 ms` | **`1.95 MiB/s`** | **`4.41 MiB/s`** | `1.50x` |
| `turbo` (`8+0+4`) | `1 MiB` | `599 ms` | `280 ms` | `1.67 MiB/s` | `3.57 MiB/s` | `1.50x` |
| `balanced` (`8+0+4`) | `1 MiB` | `853 ms` | `648 ms` | `1.17 MiB/s` | `1.54 MiB/s` | `1.50x` |

- **桶内文件数有界不膨胀（默认自动回收）**：
  - `direct (1+0+0)`：`U5SV1` 单指针恒定 **`2`** 个对象（`1` 对象 + `1` `.idex`）；`SV5MP` 8 步滑窗严格封顶 **`10`** 个对象。
  - `lite (2+0+1)`：`SV5MP` 8 步滑窗严格封顶 **`28`** 个对象（`9 × 3 + 1`）。
  - `8+0+4`：`U5SV1` 恒定 **`13`** 个对象；`SV5MP` 8 步滑窗严格封顶 **`109`** 个对象（`9 × 12 + 1`）。
- **私有桶安全校验**：未携带 SigV4 签名的匿名 `GET` 直接返回 **`HTTP 403 Forbidden`**。
- **空闲 `304 Not Modified` 轮询**：**P50 `50.1 ms` / P95 `58.1 ms`**，响应体 **`0 B`**。
- **混合流量代理实测（私有 COS `direct`）**：免加密 `SOCKS5h` **`2.00 s`** / `HTTP CONNECT` **`2.17 s`**；端到端加密 `SOCKS5h` **`2.44 s`** / `HTTP CONNECT` **`2.35 s`**。

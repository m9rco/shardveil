---
title: "模式选择与动态速率/成本控制"
description: "ghost / balanced / resilient / turbo 安全与性能取舍、AIMD 防限流与 60s 流量护栏"
---
# 模式选择、动态速率与云流量成本控制

在隐蔽通信场景下，**隐蔽性/安全性**、**传输延迟/吞吐**与**公有云 S3 账单成本**构成经典的不可能三角。ShardVeil 不强迫单一折中方案，而是内置了四档明确的运行模式（`--mode`）与每桶独立的 **动态 AIMD 速率/流量护栏引擎**，让你按实际网络环境与云厂商计费规则精准取舍。

---

## 1. 四档模式对比（安全 vs 性能 vs 成本）

可随时在终端运行 `shardveil modes` 查看内置参数表：

| 模式 (`--mode`) | 分片布局 (`K+P+D`) | 单片填充量子 | 并发数 | 分片抖动 | 诱饵掩护读 | 动态 AIMD 速率 | 60s 流量护栏 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`ghost`** | `8 + 0 + 4` (`12`) | `16 KiB` | `2` | `80..260 ms` | 全量 (`12`) | `1..8 req/s` | `8 MiB/min` | **极致隐蔽**：重度流量审查环境，隐藏一切包长与突发特征 |
| **`balanced`** *(默认)* | `8 + 0 + 4` (`12`) | `4 KiB` | `4` | `15..65 ms` | 全量 (`12`) | `2..32 req/s` | `32 MiB/min` | **均衡默认**：兼顾抗流量分析、防限流与日常延迟 |
| **`resilient`** | `8 + 4 + 4` (`16`) | `4 KiB` | `4` | `10..50 ms` | 全量 (`16`) | `2..40 req/s` | `64 MiB/min` | **多云容灾**：3 家云桶横向分散，整云宕机无损自愈 |
| **`turbo`** | `8 + 0 + 4` (`12`) | `256 B` | `6` | `0..10 ms` | 跳过 (`-33%`) | `4..96 req/s` | `128 MiB/min` | **极致性能与省流**：TCP-over-S3 隧道、按流量计费云厂商 |

### 如何做取舍？

- **注重隐蔽 > 延迟/流量**：选 `ghost` 或 `balanced`。`16 KiB` / `4 KiB` 统一量子填充抹平短消息与长消息的对象体积差异，全量诱饵掩护读让 S3 访问日志无法区分真分片与诱饵分片。
- **注重高可用与跨云防单点**：选 `resilient` 并搭配 3 家不同云厂商桶（例如 Cloudflare R2 + AWS S3 + 阿里云 OSS），牺牲 33% 校验存储开销换取「单云沦陷零泄露 + 整云宕机零丢包」。
- **注重隧道交互延迟与省流量费**：选 `turbo`。将最小填充量子降至 `256 B`（短交互帧流量减少 >90%），并跳过 4 个诱饵分片的 GET 下载（再省 33% 下行出口费），非常适合交互式 SSH 隧道。

### 频道默认与单次覆盖

```sh
# 创建频道时指定默认模式
shardveil channel add ops --provider r2 ... --mode resilient

# 单次发信或隧道按需临时切换模式（不修改频道默认配置）
shardveil send ops "urgent secret" --mode ghost
shardveil tunnel-server ops --target 127.0.0.1:22 --mode turbo
shardveil tunnel-client ops --listen 127.0.0.1:10022 --mode turbo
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

### 四档模式对比（`1 KiB` 不可压缩随机载荷）

| 模式 | 分片布局 | 单片大小 | Send P50 / Avg | Recv P50 / Avg | 单次总传输 |
| --- | --- | --- | --- | --- | --- |
| **`turbo`** | `8+0+4` | `288 B` | **363 ms** / 361 ms | **229 ms** / 247 ms | `3.4 KiB` |
| **`balanced`** *(默认)* | `8+0+4` | `4,128 B` | **735 ms** / 738 ms | **489 ms** / 484 ms | `48.4 KiB` |
| **`resilient`** | `8+4+4` | `4,128 B` | **751 ms** / 745 ms | **579 ms** / 580 ms | `64.5 KiB` |
| **`ghost`** | `8+0+4` | `16,416 B` | **2,306 ms** / 2,230 ms | **1,726 ms** / 1,727 ms | `192.4 KiB` |

### 吞吐扩展与有界对象数实测（私有 COS 桶）

| 模式 | 明文载荷 | Send Avg | Recv Avg | 有效上行 | 有效下行 | 线缆放大率 |
| --- | --- | --- | --- | --- | --- | --- |
| `turbo` | `32 KiB` | `409 ms` | `219 ms` | `78.3 KiB/s` | `146.4 KiB/s` | `1.54x` |
| `turbo` | `256 KiB` | `569 ms` | `225 ms` | `450.1 KiB/s` | **`1.11 MiB/s`** | `1.50x` |
| `turbo` | `1 MiB` | `556 ms` | `256 ms` | **`1.80 MiB/s`** | **`3.91 MiB/s`** | **`1.50x`** |
| `balanced` | `1 MiB` | `861 ms` | `581 ms` | **`1.16 MiB/s`** | **`1.72 MiB/s`** | **`1.50x`** |

- **桶内文件数有界不膨胀（默认自动回收）**：
  - `U5SV1` 单指针连发 4 轮：桶内对象数始终严格恒定 **`13 → 13 → 13 → 13`**（`12` 分片 + `1` `.idex`）。
  - `SV5MP` 8 步滑动窗口连发 12 轮：桶内对象数严格封顶 **`109`**（`9 × 12 + 1`），第 10 轮起自动批量删除滑出窗口的旧分片。
- **私有桶安全校验**：未携带 SigV4 签名的匿名 `GET` 直接返回 **`HTTP 403 Forbidden`**。
- **空闲 `304 Not Modified` 轮询**：**P50 `48.4 ms` / P95 `58.2 ms`**，响应体 **`0 B`**。
- **混合流量代理实测（私有 COS `turbo`）**：`SOCKS5h` 往返 **`2.57 s`**，`HTTP CONNECT` **`2.93 s`**。

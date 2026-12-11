---
title: "Reed-Solomon 与多云多桶路由"
description: "GF(2^8) 可选纠删码冗余、KeyedSpread 角色均衡多云横向路由与整云宕机自愈"
---
# Reed-Solomon 纠删码冗余与多云多桶横向路由

在弱网高丢包、限流频发，或单云厂商可能发生区域性故障 / 审查封禁的场景下，ShardVeil 提供两项可无缝组合的高阶能力：
1. **可选 Reed-Solomon GF(2⁸) 纠删码冗余**（`--rs-parity P`）
2. **多桶横向分片路由与 `.idex` 镜像容灾**（`shardveil channel add-bucket`）

两者协同工作时，不仅能做到 **单云彻底宕机零丢包无感自愈**，更能从数学上证明 **任何单一云厂商都无法集齐 AONT 解密门槛**。

---

## 架构拓扑（三云横向分散 + 8+4+4 纠删伪装）

```mermaid
flowchart LR
    A["Peer A (U5SV1 -> AONT -> Stripe)"] --> RS["Reed-Solomon GF(2^8)\nK=8 数据 + P=4 校验 + D=4 诱饵\n共 16 等长字典伪装分片"]
    RS --> R["BucketRouter (KeyedSpread)\n角色均衡密钥路由"]
    R --> C1["Cloud 1: AWS S3\n4 编码片 + 1~2 诱饵 + .idex 主"]
    R --> C2["Cloud 2: Cloudflare R2\n4 编码片 + 1~2 诱饵 + .idex 镜像"]
    R --> C3["Cloud 3: MinIO / 自建 shardveil-s3\n4 编码片 + 1~2 诱饵 + .idex 镜像"]
    C1 -. "单云彻底宕机 (丢 4 片)" .-> X["故障隔离"]
    C2 --> B["Peer B 自动切至镜像 .idex\n拉取剩余 8 编码片 -> RS 无损重建\n-> AONT 逆变换 -> U5SV1 拆封"]
    C3 --> B
```

---

## 1. Reed-Solomon GF(2⁸) 可选冗余模式

### 几何模型与平滑兼容

分片几何 `ShardGeometry` 由三个参数定义：
- `real_shards`（`K`，默认 `8`）：经条带交错切分的 AONT 系统数据分片数。
- `rs_parity_shards`（`P`，默认 `0`，即关闭）：基于 GF(2⁸) 系统码（Systematic Reed-Solomon）生成的冗余校验分片数。
- `decoy_shards`（`D`，默认 `4`）：与真实/校验分片等长、同字典封装的诱饵分片数。

总发射分片数为 `N - 1 = K + P + D`（连同 `.idex` 原子指针共 `N` 个对象）。`rs_parity_shards` 字段在 `.idex` 序列化中带有 `#[serde(default)]`，老版本 `P = 0` 的 `.idex` 文档可 100% 平滑读取。

### 典型几何配置对比

| 模式 | `K` (真数据) | `P` (RS 校验) | `D` (诱饵) | `N - 1` 总分片 | 最大可容忍丢片/篡改 | 适用场景 |
| --- | --- | --- | --- | --- | --- | --- |
| **默认高隐蔽** | `8` | `0` | `4` | `12` | `0`（零容忍，任一缺片即报错） | 单桶低带宽、极致抗截获 |
| **固定 12 片抗丢包** | `6` | `2` | `4` | `12` | 任意 `2` 编码片 | 保持固定 12 片流量指纹 + 抗偶发丢包 |
| **三云容灾高可用** | `8` | `4` | `4` | `16` | 任意 `4` 编码片（= 整座云桶） | 3 家云厂商跨桶聚合 + 整云宕机无感自愈 |

### 抗篡改与 AONT 安全阈值证明

1. **同时抵御丢包与主动篡改**：接收端会先用混合组装字典的 8 字节密钥完整性尾部（`codebook trailer MAC`）校验每个下载分片；无论是 S3 节点失联（`503`/超时/404）还是中间人修改某分片字节，只要失败即标记为擦除（Erasure），当存活合法编码片数 ≥ `K` 时，Reed-Solomon 自动重建全部 `K` 个原始数据分片。
2. **严格保持 AONT 抗截获下界**：若攻击者或故障导致存活合法编码片数 < `K`，Reed-Solomon 方程组欠定，无法恢复完整 AONT 包；缺少哪怕 1 字节都无法算出 `BLAKE3(C)`，包密钥 `K_pkg` 保持 256-bit 均匀熵，**U5SV1 外层与明文零泄露**。

---

## 2. 多桶横向分片路由（Multi-Bucket Horizontal Routing）

ShardVeil 的 `BucketRouter` 支持为同一个逻辑频道挂载任意数量的异构 S3 桶（例如 AWS S3 + Cloudflare R2 + 阿里云 OSS + 自建 `shardveil-s3`），每个桶可独立配置 Endpoint、Region、AccessKey/SecretKey、Path-Style/Virtual-Host-Style、路由权重与 `.idex` 镜像开关。

### 三种路由策略（`--routing`）

| 策略 | 参数值 | 算法与安全特性 |
| --- | --- | --- |
| **角色均衡密钥分散（默认）** | `keyed-spread` | 将编码片（`K + P`）与诱饵片（`D`）分别按桶数 `M` 均衡分配，再以 `BLAKE3_XOF(schedule_key, epoch)` 驱动 Fisher-Yates 置换打散。 |
| **物理槽位轮询** | `round-robin` | 按已置换的物理槽位号 `slot_index % M` 确定性轮询分配。 |
| **加权环路由** | `weighted` | 按各桶配置的 `--weight` 权重构建密钥置换环，适配不同云厂商带宽/免费额度配比。 |

### 为什么 `keyed-spread` 是确定性容灾 + 确定性零单云泄露？

以 **3 云桶 + `8 真 + 4 RS + 4 诱饵`** 为例：
- 12 个编码片在每个 epoch 都会被**精确均分为 `[4, 4, 4]`** 落入三家云厂商的桶中，4 个诱饵片被均分为 `[2, 1, 1]`（每 epoch 轮换偏移）。
- **单云沦陷零泄露**：任意一家云厂商哪怕交出其桶内全部对象，也仅掌握 4 个编码片（远小于恢复门槛 `K = 8`），无法反转 AONT。
- **整云宕机 100% 确定性自愈**：任意一家云厂商（即便是主桶！）彻底离线，仅丢失 4 个编码片，剩余两云必定保有精确 `4 + 4 = 8 = K` 个合法编码片，且接收端会自动从健康镜像桶读取最高已认证 `epoch` 的 `.idex` 完成无损重建！

---

## 3. 实战配置示例（三云高可用频道）

```sh
# 1. 创建主频道（AWS S3，启用 8 真 + 4 RS + 4 诱饵 + keyed-spread）
shardveil channel add tricloud \
  --endpoint https://s3.us-east-1.amazonaws.com \
  --bucket corp-edge-us \
  --region us-east-1 \
  --access-key "$AWS_AK" --secret-key "$AWS_SK" \
  --virtual-host-style \
  --namespace ha/v1 \
  --peer "shardveil-v1 <PEER_PUB>" \
  --real-shards 8 --rs-parity 4 --decoy-shards 4 \
  --routing keyed-spread

# 2. 挂载第二云桶（Cloudflare R2，自动镜像 .idex）
shardveil channel add-bucket tricloud \
  --label cf-r2 \
  --endpoint "https://<ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --bucket corp-edge-r2 \
  --region auto \
  --access-key "$R2_AK" --secret-key "$R2_SK"

# 3. 挂载第三云桶（自建 shardveil-s3 或 MinIO，自动镜像 .idex）
shardveil channel add-bucket tricloud \
  --label self-s3 \
  --endpoint https://s3.example.com \
  --bucket corp-edge-eu \
  --access-key "$SELF_AK" --secret-key "$SELF_SK"

# 4. 发信与查验（输出中可见 buckets=3 idex_mirrors=3）
shardveil send tricloud "multi-cloud resilient secret"
shardveil inspect tricloud
```

> [!IMPORTANT]
> 通信双端必须以**相同的桶顺序与标签数量**配置同一套多桶列表（或确保相同的 `extra_buckets` 顺序与 `routing_policy`），这样双端基于共享的 `schedule_key` 才能算出完全一致的槽位→云桶路由映射。

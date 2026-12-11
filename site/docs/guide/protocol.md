---
title: "线缆与加密协议规范 (v1)"
description: "U5SV1 双层 AEAD、AONT、混合字典、8真4诱饵、五魔术头 .idex 与代理多路复用帧规范"
---
# ShardVeil 线缆与密码学协议规范 (v1)

本文档定义 `shardveil-core`、`shardveil-agent`、`apple/ShardVeilKit` 以及可选服务端 `shardveil-s3` 共同遵循的字节级密码学原语、线缆格式、五魔术头 `.idex` 兼容契约、多路复用代理帧规范与 S3 REST 接口覆盖。

---

## 1. 身份体系与密钥层级

### 1.1 对等体身份
每个节点持有 32 字节 `master_seed`，经 `HKDF-SHA256(salt = "shardveil-identity-seed-v1", ikm = master_seed)` 派生：
- `ed25519_seed = HKDF-Expand(info = "ed25519-identity", len = 32)` → Ed25519 签名密钥对
- `x25519_secret = HKDF-Expand(info = "x25519-static", len = 32)` → X25519 静态密钥对

公开交换格式：
- **原始公钥（64 字节）**：`ed25519_pub (32B) || x25519_pub (32B)`
- **公开身份行**：`"shardveil-v1 " || base64_std(raw_public_identity)`
- **指纹（`pin`）**：`"SHA256:" || base64_std_no_pad(SHA256(raw_public_identity))`

### 1.2 对称通道根密钥
配对双方 `(A, B)` 共享 `channel_id` 与可选 `psk`，计算与顺序无关的 32 字节 `channel_root_key`：

```text
dh_static = X25519(local.x25519_secret, peer.x25519_pub)   # 拒绝全零低阶点
(pk1, pk2) = sort_lex(A.raw_public, B.raw_public)
salt = SHA256("shardveil-channel-root-v1" || pk1 || pk2 || u32_be(len(channel_id)) || channel_id)
ikm  = dh_static || optional_psk
channel_root_key = HKDF-SHA256(salt, ikm, info = "shardveil-channel-root-key", len = 32)
```

### 1.3 配对深链 URI
```text
shardveil://channel?endpoint=<urlenc>&bucket=<urlenc>&region=<urlenc>&channel=<urlenc>&peer=<urlenc>&pin=SHA256:<b64>[&psk=<urlenc>]
```

---

## 2. 内层双层认证加密（`U5SV1`）

每条消息、文件、代理或隧道批次均使用两套独立 AEAD 算法族封装为具备前向保密性的 `U5SV1` 信封：
- **Layer 1（内层 AEAD）**：`AES-256-GCM`
- **Layer 2（外层 AEAD）**：`ChaCha20-Poly1305`

### 2.1 逐信封密钥派生
发送方每次生成全新临时 X25519 密钥对 `(eph_priv, eph_pub)` 与 16 字节随机 `envelope_id`：

```text
eph_shared    = X25519(eph_priv, recipient.x25519_pub)      # 拒绝全零
static_shared = X25519(sender.x25519_secret, recipient.x25519_pub)
ikm           = eph_shared || static_shared || optional_psk
salt          = SHA256("U5SV1-KDF-SALT-v1" || u32_be(len(channel_id)) || channel_id
                       || u64_be(epoch) || u64_be(seq) || envelope_id || eph_pub)
okm (88B)     = HKDF-SHA256(salt, ikm, info = "U5SV1-DOUBLE-AEAD-KEYS-v1", len = 88)

k_inner     = okm[0..32]    # AES-256-GCM 密钥
nonce_inner = okm[32..44]   # AES-256-GCM 96-bit Nonce
k_outer     = okm[44..76]   # ChaCha20-Poly1305 密钥
nonce_outer = okm[76..88]   # ChaCha20-Poly1305 96-bit Nonce
```

### 2.2 内层明文帧（由 Layer 1 AES-256-GCM 保护）
```text
offset  len    field
0       1      kind (0x01=Text, 0x02=Binary, 0x03=File, 0x10=TunnelData, 0x11=TunnelCtrl, 0x20=Heartbeat)
1       1      inner_flags (bit 0: RFC 1951 原始 DEFLATE 压缩)
2       8      timestamp_ms (u64 BE)
10      8      seq (u64 BE)
18      32     sender_ed25519_pub
50      4      payload_len (u32 BE)
54      L      payload (原始或 DEFLATE 压缩载荷)
54+L    2      padding_len (u16 BE)
56+L    P      CSPRNG 随机填充
56+L+P  64     ed25519_sig = Ed25519_Sign(sender_ed25519, SHA256("U5SV1-INNER-ED25519-SIG-v1"
                             || u32_be(len(channel_id)) || channel_id || epoch || seq
                             || envelope_id || eph_pub || inner_body[0..56+L+P]))
```

### 2.3 外层 76 字节头与 Layer 2 ChaCha20-Poly1305
```text
offset  len  field
0       5    magic = b"U5SV1"
5       1    version = 0x01
6       1    outer_flags (bit 1: 要求 PSK)
7       1    suite_id = 0x01 (AES-256-GCM + ChaCha20-Poly1305)
8       8    epoch (u64 BE)
16      8    seq (u64 BE)
24      16   envelope_id
40      32   eph_pub (X25519)
72      4    outer_ct_len (u32 BE, 等于 len(ct_l1) + 16)
```

---

## 3. AONT 全有或全无变换

在分片前，完整的 `u5sv1_env`（含 `U5SV1` 头与 `eph_pub`）经过基于 BLAKE3 的 AONT 变换（开销固定 `+40` 字节）：

```text
M'          = b"AONT" || u32_be(len(u5sv1_env)) || u5sv1_env
K_pkg       = OsRng(32 bytes)
masked_body = M' XOR BLAKE3_XOF(derive_key("shardveil-aont-stream-v1", K_pkg))
H           = BLAKE3_derive_key("shardveil-aont-digest-v1", masked_body)
tail        = K_pkg XOR H                                   # 32 bytes
aont_pkg    = masked_body || tail
```

逆变换要求 `masked_body` 与 `tail` **100% 完整无损**，缺失任意 1 字节均无法计算 `H`，`K_pkg` 保持完整 256-bit 熵。

---

## 4. 固定 `N - 1` 分片合成：条带交错 + 可选 RS + 8 真 4 诱饵 + 混合字典

- **轮次调度密钥**：`schedule_key = BLAKE3_derive_key("shardveil-epoch-schedule-v1", channel_root_key || u32_be(len(channel_id)) || channel_id || u64_be(epoch) || envelope_id || mix_salt)`。
- **分片几何 (`N - 1 = K + P + D`)**：
  - 默认：`8 真 + 0 RS + 4 诱饵 = 12` 分片（+ `.idex` 共 13 对象）。
  - 多云容灾（`resilient`）：`8 真 + 4 RS + 4 诱饵 = 16` 分片，采用 GF(2⁸)（本原多项式 `0x11D`）系统化 Vandermonde Reed-Solomon 编码。
- **条带交错**：按 64B 条带对齐后，每轮通过 `BLAKE3_XOF("shardveil-stripe-perm-v1", ...)` Fisher-Yates 置换打散至 8 个真分片。
- **诱饵与物理槽位映射**：4 个诱饵由 `BLAKE3_XOF("shardveil-decoy-body-v1", ...)` 确定性生成，全部逻辑分片经 `shardveil-slot-perm-v1` 置换写入物理槽位 `0..N-2`。
- **混合组装字典（Codebook）**：默认内置 `shardveil-builtin-v1`（规范 JSON ID `f9c5100f911eaa4cec4571a78e5acd96`），提供拟真 S3 对象路径/MIME、24B 容器头、16 页 256B 双射 S-Box 条带字节混合以及 8B BLAKE3 完整性尾部。

---

## 5. 五魔术头原子指针（`.idex`）与平滑兼容

存放在 `<namespace>/.idex`，通过 S3 条件写 `If-Match: <prev_etag>` / `If-None-Match: *` 实现无锁 CAS 原子切换：

| 魔术头 | 十六进制 | 版本 | 兼容与功能定位 |
| --- | --- | --- | --- |
| `U5SV1` | `55 35 53 56 31` | `0x01` | 规范 v1 单指针原子提交（含防回滚链） |
| `IDEX1` | `49 44 45 58 31` | `0x01` | 轻量兼容 v1 紧凑格式 |
| `IDX5A` | `49 44 58 35 41` | `0x02` | 隐蔽伪装头（AAD 内嵌 32B 遥测 JSON 掩护前缀） |
| `SV5MP` | `53 56 35 4D 50` | `0x03` | 多指针滑动窗口环（当前 + 最多 8 条历史 epoch 追平） |
| `U5S2C` | `55 35 53 32 43` | `0x04` | 前向可扩展 TLV 指针（未知非关键 TLV 平滑跳过，未知关键 TLV 安全拒绝） |

---

## 6. 多路复用隧道与混合流量代理帧规范

封装于 `MessageKind::TunnelData` (`0x10`) 内，按子命名空间隔离：
- 静态 TCP/SSH 隧道：`<ns>/c2s` 与 `<ns>/s2c`
- 混合 SOCKS5 + HTTP/HTTPS 流量代理：`<ns>/proxy-c2s` 与 `<ns>/proxy-s2c`

批量合并帧格式（20–25 ms 窗口合并，单批最高 192 KiB）：
```text
batch := u32_be(frame_count) || frame[0] || ... || frame[frame_count - 1]
frame := op(u8) || stream_id(u32_be) || payload_len(u32_be) || payload[payload_len]
```

| 操作码 | 名称 | 载荷定义 |
| --- | --- | --- |
| `0x01` | `FRAME_OPEN` | 空（打开固定 `tunnel-server` 目标） |
| `0x02` | `FRAME_DATA` | 原始 TCP 流字节 |
| `0x03` | `FRAME_CLOSE` | 空（优雅关闭指定流） |
| `0x10` | `OP_PROXY_OPEN` | `u16_be(host_len) \|\| host_utf8 \|\| u16_be(port)`（远端执行 DNS 解析） |
| `0x11` | `OP_PROXY_OPEN_ACK` | `status(u8: 0=成功, 1=失败, 2=策略拒绝, 3=不可达, 4=连接被拒) \|\| utf8_msg` |

---

## 7. S3 REST 协议覆盖（`S3Client` 与可选 `shardveil-s3`）

完整支持 AWS Signature Version 4（Header 与 Presigned Query）、Path-Style / Virtual-Host-Style、桶管理、对象 CRUD、`If-Match`/`If-None-Match` 条件 CAS、`Range` 断点读、`ListObjectsV1/V2`、`CopyObject`、批量 XML `DeleteObjects` 以及完整 Multipart Upload 生命周期。

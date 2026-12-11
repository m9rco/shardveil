---
title: "Wire & Crypto Specification (v1)"
description: "U5SV1 double AEAD, AONT, codebook, 8+4 shards, 5-magic .idex, and multiplexed proxy framing"
---
# ShardVeil Wire & Cryptographic Protocol Specification (v1)

This document defines the exact cryptographic primitives, binary wire formats, `.idex` five-magic-header compatibility contract, S3 REST interface coverage, concurrency pacing, and multiplexed traffic proxy framing shared across `shardveil-core`, `shardveil-agent`, `apple/ShardVeilKit`, and optional `shardveil-s3`.

---

## 1. Identities & Key Hierarchy

### 1.1 Peer Identity
Each peer holds a 32-byte `master_seed` expanded via `HKDF-SHA256(salt = "shardveil-identity-seed-v1", ikm = master_seed)`:
- `ed25519_seed = HKDF-Expand(info = "ed25519-identity", len = 32)` -> Ed25519 signing keypair
- `x25519_secret = HKDF-Expand(info = "x25519-static", len = 32)` -> X25519 static keypair

Shareable formats:
- **Raw Public Identity (64 bytes)**: `ed25519_pub (32B) || x25519_pub (32B)`
- **Public Identity Line**: `"shardveil-v1 " || base64_std(raw_public_identity)`
- **Fingerprint (`pin`)**: `"SHA256:" || base64_std_no_pad(SHA256(raw_public_identity))`

### 1.2 Symmetric Channel Root Key
Two paired peers `(A, B)` sharing `channel_id` and optional `psk` compute an order-independent `channel_root_key` (32 bytes):

```text
dh_static = X25519(local.x25519_secret, peer.x25519_pub)   # reject all-zero
(pk1, pk2) = sort_lex(A.raw_public, B.raw_public)
salt = SHA256("shardveil-channel-root-v1" || pk1 || pk2 || u32_be(len(channel_id)) || channel_id)
ikm  = dh_static || optional_psk
channel_root_key = HKDF-SHA256(salt, ikm, info = "shardveil-channel-root-key", len = 32)
```

### 1.3 Pairing Deep-Link URI
```text
shardveil://channel?endpoint=<urlenc>&bucket=<urlenc>&region=<urlenc>&channel=<urlenc>&peer=<urlenc>&pin=SHA256:<b64>[&psk=<urlenc>]
```

---

## 2. Inner Double-Layer Authenticated Encryption (`U5SV1`)

Every message/file/proxy/tunnel batch is sealed into a forward-secret, double-authenticated `U5SV1` envelope using two independent AEAD cipher families:
- **Layer 1 (Inner AEAD)**: `AES-256-GCM`
- **Layer 2 (Outer AEAD)**: `ChaCha20-Poly1305`

### 2.1 Per-Envelope Key Derivation
Sender generates a fresh ephemeral X25519 keypair `(eph_priv, eph_pub)` and random 16-byte `envelope_id`:

```text
eph_shared    = X25519(eph_priv, recipient.x25519_pub)      # reject all-zero
static_shared = X25519(sender.x25519_secret, recipient.x25519_pub)
ikm           = eph_shared || static_shared || optional_psk
salt          = SHA256("U5SV1-KDF-SALT-v1" || u32_be(len(channel_id)) || channel_id
                       || u64_be(epoch) || u64_be(seq) || envelope_id || eph_pub)
okm (88B)     = HKDF-SHA256(salt, ikm, info = "U5SV1-DOUBLE-AEAD-KEYS-v1", len = 88)

k_inner     = okm[0..32]    # AES-256-GCM key
nonce_inner = okm[32..44]   # AES-256-GCM 96-bit nonce
k_outer     = okm[44..76]   # ChaCha20-Poly1305 key
nonce_outer = okm[76..88]   # ChaCha20-Poly1305 96-bit nonce
```

### 2.2 Inner Plaintext Frame (Protected by Layer 1 AES-256-GCM)
```text
offset  len    field
0       1      kind (0x01=Text, 0x02=Binary, 0x03=File, 0x10=TunnelData, 0x11=TunnelCtrl, 0x20=Heartbeat)
1       1      inner_flags (bit 0: RFC 1951 raw DEFLATE compressed)
2       8      timestamp_ms (u64 BE)
10      8      seq (u64 BE)
18      32     sender_ed25519_pub
50      4      payload_len (u32 BE)
54      L      payload (raw or raw-DEFLATE compressed)
54+L    2      padding_len (u16 BE)
56+L    P      random CSPRNG padding
56+L+P  64     ed25519_sig = Ed25519_Sign(sender_ed25519, SHA256("U5SV1-INNER-ED25519-SIG-v1"
                             || u32_be(len(channel_id)) || channel_id || epoch || seq
                             || envelope_id || eph_pub || inner_body[0..56+L+P]))
```

Layer 1 AAD:
```text
aad_l1 = "U5SV1:L1:AES256GCM:" || u32_be(len(channel_id)) || channel_id || epoch || seq || envelope_id || eph_pub
ct_l1  = AES_256_GCM_Seal(k_inner, nonce_inner, inner_frame, aad_l1)
```

### 2.3 Outer Envelope Header & Layer 2 ChaCha20-Poly1305 (76-byte Header)
```text
offset  len  field
0       5    magic = b"U5SV1"
5       1    version = 0x01
6       1    outer_flags (bit 1: PSK required)
7       1    suite_id = 0x01 (AES-256-GCM + ChaCha20-Poly1305)
8       8    epoch (u64 BE)
16      8    seq (u64 BE)
24      16   envelope_id
40      32   eph_pub (X25519)
72      4    outer_ct_len (u32 BE, equals len(ct_l1) + 16)
```

Layer 2 AAD & final U5SV1 envelope:
```text
aad_l2    = "U5SV1:L2:CHACHA20POLY1305:" || header[0..76]
ct_l2     = ChaCha20Poly1305_Seal(k_outer, nonce_outer, ct_l1, aad_l2)
u5sv1_env = header[0..76] || ct_l2
```

---

## 3. AONT (All-or-Nothing Transform)

Before sharding, the entire `u5sv1_env` (including its `U5SV1` header and `eph_pub`) is passed through a BLAKE3-based Rivest/Boyko AONT (`+40` bytes overhead):

```text
M'          = b"AONT" || u32_be(len(u5sv1_env)) || u5sv1_env
K_pkg       = OsRng(32 bytes)
masked_body = M' XOR BLAKE3_XOF(derive_key("shardveil-aont-stream-v1", K_pkg))
H           = BLAKE3_derive_key("shardveil-aont-digest-v1", masked_body)
tail        = K_pkg XOR H                                   # 32 bytes
aont_pkg    = masked_body || tail
```

Inversion requires **100% of `masked_body` and `tail` intact**:
1. `H = BLAKE3_derive_key("shardveil-aont-digest-v1", masked_body)`
2. `K_pkg = tail XOR H`
3. `M' = masked_body XOR BLAKE3_XOF(K_pkg)`
4. Constant-time verify `M'[0..4] == b"AONT"` and exact length.

---

## 4. Fixed `N - 1` Shard Synthesis: Stripe Interleaving + Optional RS + 8 Real / 4 Decoy + Codebook

### 4.1 Epoch Schedule Key
```text
schedule_key = BLAKE3_derive_key(
    "shardveil-epoch-schedule-v1",
    channel_root_key || u32_be(len(channel_id)) || channel_id || u64_be(epoch) || envelope_id || mix_salt
)
```

### 4.2 Geometry (`N - 1 = K + P + D`)
- Default (`balanced` / `ghost` / `turbo`): `real_shards = 8`, `rs_parity_shards = 0`, `decoy_shards = 4` (`N - 1 = 12` shards + `.idex` = `13`).
- Multi-cloud HA (`resilient`): `real_shards = 8`, `rs_parity_shards = 4`, `decoy_shards = 4` (`N - 1 = 16` shards + `.idex` = `17`), using systematic GF(2⁸) Reed-Solomon (`0x11D` primitive polynomial, Vandermonde systematic generator matrix).
- `stripe_size = 64` bytes (configurable multiple of 16).
- `min_shard_quantum`: `16 KiB` (`ghost`), `4 KiB` (`balanced`/`resilient`), `256 B` (`turbo`).

### 4.3 Stripe Interleaving, Decoys & Hybrid Codebook
1. Compute `per_shard_len = align_up(max(ceil(len(aont_pkg) / real_shards), min_shard_quantum), stripe_size)` and pad `aont_pkg` with CSPRNG bytes.
2. For each round `r = 0 .. per_shard_len / stripe_size`, scatter stripes across `0..real_shards` via Fisher-Yates permutation `BLAKE3_XOF("shardveil-stripe-perm-v1", schedule_key || epoch || r)`.
3. Optionally generate `P` systematic GF(2⁸) Reed-Solomon parity shards of identical length `per_shard_len`.
4. Synthesize `decoy_shards = 4` deterministic bodies via `BLAKE3_XOF("shardveil-decoy-body-v1", schedule_key || epoch || decoy_idx)`.
5. Permute `[real, parity, decoy]` into physical slots `0..total_n` via `BLAKE3_XOF("shardveil-slot-perm-v1", schedule_key || epoch || 0)`.
6. Wrap each shard with the built-in default codebook (`shardveil-builtin-v1`, ID `f9c5100f911eaa4cec4571a78e5acd96`) or custom JSON codebook: 24-byte container header + stripe-indexed 16-page bijective S-Box XOR mixing + 8-byte BLAKE3 integrity trailer.

---

## 5. Five-Magic-Header Atomic Pointer (`.idex`) & Smooth Compatibility

Stored at `<namespace>/.idex` (or `.idex` if namespace is empty) and updated atomically via S3 `If-Match: <prev_etag>` / `If-None-Match: *`.

### 5.1 Five Canonical 5-Byte Magic Headers

| Magic | Hex Bytes | Version Byte | Behavior & Compatibility Role |
| --- | --- | --- | --- |
| `U5SV1` | `55 35 53 56 31` | `0x01` | Canonical v1 single-commit atomic pointer with anti-rollback hash chain. |
| `IDEX1` | `49 44 45 58 31` | `0x01` | Legacy compact v1 compatible format (smallest body, no ring/TLV). |
| `IDX5A` | `49 44 58 35 41` | `0x02` | Stealth disguised pointer carrying a 32-byte telemetry JSON cover prefix authenticated in AAD. |
| `SV5MP` | `53 56 35 4D 50` | `0x03` | Multi-pointer sliding-window ring (current commit + up to 8 recent commits for catch-up). |
| `U5S2C` | `55 35 53 32 43` | `0x04` | Forward-compatible extensible TLV pointer (`critical = false` unknown TLVs skipped smoothly; `critical = true` unknown TLVs rejected safely). |

### 5.2 `.idex` Binary Envelope
```text
offset          len  field
0               5    magic (one of U5SV1 | IDEX1 | IDX5A | SV5MP | U5S2C)
5               1    format_version
6               1    flags (bit 0: history ring, bit 1: TLV extensions)
7               1    disguise_len (0 for most magics; 32 for IDX5A)
8               12   nonce (random 96-bit ChaCha20-Poly1305 nonce)
20              4    ct_len (u32 BE, plaintext_len + 16)
24              D    disguise_prefix (D = disguise_len)
24+D            C    ChaCha20Poly1305_Seal(k_idex, nonce, body,
                       aad = "SHARDVEIL-IDEX-AAD-v1:" || channel_id || raw[0..24+D])
```
where `k_idex = BLAKE3_derive_key("shardveil-idex-aead-key-v1", channel_root_key || u32_be(len(channel_id)) || channel_id)`.

---

## 6. Multiplexed Tunnel & Mixed Traffic Proxy Framing

Carried inside `MessageKind::TunnelData` (`0x10`) envelopes over directional sub-namespaces:
- Static TCP tunnel: `<ns>/c2s` & `<ns>/s2c`
- Mixed SOCKS5 + HTTP/HTTPS traffic proxy: `<ns>/proxy-c2s` & `<ns>/proxy-s2c`

Batch wire layout (coalesced over a 20–25 ms window up to 192 KiB):
```text
batch := u32_be(frame_count) || frame[0] || ... || frame[frame_count - 1]
frame := op(u8) || stream_id(u32_be) || payload_len(u32_be) || payload[payload_len]
```

| Opcode | Name | Payload |
| --- | --- | --- |
| `0x01` | `FRAME_OPEN` | Empty (static `tunnel-server` target) |
| `0x02` | `FRAME_DATA` | Raw TCP stream bytes |
| `0x03` | `FRAME_CLOSE` | Empty (graceful stream close) |
| `0x10` | `OP_PROXY_OPEN` | `u16_be(host_len) \|\| host_utf8 \|\| u16_be(port)` (remote DNS on exit node) |
| `0x11` | `OP_PROXY_OPEN_ACK` | `status(u8: 0=OK, 1=Fail, 2=Blocked, 3=Unreachable, 4=Refused) \|\| utf8_msg` |

---

## 7. S3 REST Protocol Coverage (`S3Client` & Optional `shardveil-s3`)

Supports AWS Signature Version 4 (`AWS4-HMAC-SHA256`, Header & Presigned Query), Path-Style & Virtual-Host-Style URLs, `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`, `ListObjectsV2`, `ListObjects` (v1), `PutObject` (with `If-Match` / `If-None-Match: *` CAS), `CopyObject`, `GetObject` (with `Range` & `If-None-Match` 304), `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML), and complete Multipart Upload (`Create` / `UploadPart` / `ListParts` / `ListUploads` / `Complete` / `Abort`).

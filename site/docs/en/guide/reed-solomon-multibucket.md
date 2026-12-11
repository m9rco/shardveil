---
title: "Reed-Solomon & Multi-Cloud Routing"
description: "GF(2^8) erasure coding, KeyedSpread role-balanced multi-bucket routing & cloud-outage failover"
---
# Reed-Solomon Erasure Redundancy & Multi-Cloud Bucket Routing

To survive severe packet loss, cloud throttling, or a **complete regional outage / takedown of an entire cloud provider**, ShardVeil combines two orthogonal mechanisms:
1. **Optional GF(2⁸) Reed-Solomon Erasure Coding** (`--rs-parity P` or `--mode resilient`)
2. **Horizontal Multi-Bucket Shard Routing & Mirrored `.idex` Failover** (`shardveil channel add-bucket`)

Together, they guarantee both **lossless automatic recovery if an entire cloud goes offline** and **mathematical zero-leakage if any single cloud provider is compromised**.

---

## Multi-Cloud Topology (`8 Data + 4 RS Parity + 4 Decoy`)

```mermaid
flowchart LR
    A["Peer A (U5SV1 -> AONT -> Stripe)"] --> RS["Reed-Solomon GF(2^8)\nK=8 Data + P=4 Parity + D=4 Decoy\n16 Uniform Codebook Shards"]
    RS --> R["BucketRouter (KeyedSpread)\nRole-Balanced Keyed Routing"]
    R --> C1["Cloud 1: Cloudflare R2\n4 Coded + 1~2 Decoy + .idex Primary"]
    R --> C2["Cloud 2: AWS S3\n4 Coded + 1~2 Decoy + .idex Mirror"]
    R --> C3["Cloud 3: Aliyun OSS / Backblaze B2\n4 Coded + 1~2 Decoy + .idex Mirror"]
    C1 -. "Total Cloud Outage (-4 Shards)" .-> X["Isolated Fault"]
    C2 --> B["Peer B Fails Over to Mirror .idex\nFetches 8 Remaining Coded Shards -> RS Heal\n-> Invert AONT -> Open U5SV1"]
    C3 --> B
```

---

## Why `KeyedSpread` + `RS(8, 4)` Is Mathematically Airtight

With `M = 3` cloud buckets and `8 data + 4 RS parity = 12` coded shards:
- `BucketRouter` (`RoutingPolicy::KeyedSpread`) separates coded (`K + P`) and decoy (`D`) slots and balances each evenly across all `M` buckets via per-epoch keyed Fisher-Yates permutations.
- **Anti-Single-Cloud Compromise**: Every cloud provider receives **exact 4 coded shards** (`4 < K = 8`). Even full access to one cloud's storage cannot reach the AONT inversion threshold (`0 bits` leaked).
- **Deterministic Single-Cloud Outage Failover**: If any 1 of the 3 cloud providers goes completely dark (or actively corrupts all 4 of its shards), the remaining 2 clouds still serve **8 valid coded shards (`== K`)** plus an authenticated `.idex` mirror, allowing **100% deterministic GF(2⁸) Reed-Solomon recovery**.

---

## Configuration Example

```sh
# 1. Primary bucket (Cloudflare R2) in resilient mode (8+4+4)
shardveil channel add ops \
  --provider r2 --endpoint "https://<ACCT>.r2.cloudflarestorage.com" \
  --bucket edge-r2 --access-key "$R2_AK" --secret-key "$R2_SK" \
  --peer "shardveil-v1 <PEER_PUB>" --mode resilient --routing keyed-spread

# 2. Attach Cloud #2 (AWS S3) and Cloud #3 (Aliyun OSS) — both mirror `.idex` by default
shardveil channel add-bucket ops --label aws-us --provider aws --region us-east-1 \
  --bucket edge-aws --access-key "$AWS_AK" --secret-key "$AWS_SK"

shardveil channel add-bucket ops --label oss-hk --provider oss --region cn-hongkong \
  --bucket edge-oss --access-key "$OSS_AK" --secret-key "$OSS_SK"
```

Supported routing policies (`--routing`):
- `keyed-spread` *(recommended default)*: Per-epoch keyed role-balanced distribution across all clouds.
- `round-robin`: Deterministic slot modulo assignment.
- `weighted`: Proportional weighted shard distribution (`--weight <N>` per bucket).

---
title: "Optional Self-Hosted shardveil-s3"
description: "Standards-compliant zero-knowledge S3 HTTP server, SigV4, CAS, Multipart & ephemeral RAM store"
---
# Optional Self-Hosted `shardveil-s3` Zero-Knowledge S3 Server

> **Optional Add-On**: For most P2P use cases, **no self-hosted server is needed** — use Cloudflare R2, AWS S3, Aliyun OSS, Tencent COS, or Backblaze B2 directly for better stealth and zero server maintenance.  
> Install `shardveil-s3` (`install.sh --role both`) only when you need an air-gapped/intranet relay, ephemeral RAM-only zero-disk storage (`--ephemeral`), or full self-hosted control over one bucket in a multi-cloud cluster.

`shardveil-s3` is a Rust (`axum` + `tokio`) standards-compliant S3 HTTP server compatible with `shardveil`, the Apple companion app, `aws s3 --endpoint-url`, `rclone`, and `mc`, while remaining strictly zero-knowledge.

---

## Full S3 REST API Coverage

| Category | S3 Operations | Key Features |
| --- | --- | --- |
| **Auth** | AWS Signature Version 4 | Header & Presigned Query (`AWS4-HMAC-SHA256`), `x-amz-content-sha256`, ±15 min clock skew, constant-time verify |
| **Buckets** | `ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket` | Bucket name validation, `409 BucketNotEmpty` / `BucketAlreadyOwnedByYou` |
| **Listing** | `ListObjectsV2`, `ListObjects` (v1) | `prefix`, `delimiter`, `max-keys`, `continuation-token`, `start-after`, `CommonPrefixes` |
| **Objects** | `PutObject`, `CopyObject`, `GetObject`, `HeadObject`, `DeleteObject`, `DeleteObjects` | MD5 `ETag`, `x-amz-meta-*`, **conditional CAS (`If-Match` / `If-None-Match: *`)**, byte `Range` (`206`), `304 Not Modified`, batch XML delete |
| **Multipart** | `Create`, `UploadPart`, `ListParts`, `ListUploads`, `Complete`, `Abort` | Full multipart lifecycle with composite multipart `ETag` and conditional CAS |
| **Health** | `GET /_shardveil/healthz` | Unauthenticated liveness probe (underscores cannot collide with valid S3 bucket names) |

---

## Storage Backends & Quick Run

1. **Atomic Filesystem Store (`FsStore`, `--data-dir <path>`)**: SHA-256 key hashing (immune to path traversal) + write-temp → `sync_all()` → atomic `rename` with RwLock CAS linearizability.
2. **Ephemeral RAM-Only Store (`MemStore`, `--ephemeral`)**: Zero bytes written to disk; disappears cleanly on process exit.
3. **Automatic TTL Reaper (`--ttl-secs <seconds>`)**: Sweeps expired shard blobs periodically while **always preserving `.idex` pointers**.

```sh
shardveil-s3 \
  --listen 127.0.0.1:9000 \
  --data-dir /var/lib/shardveil-s3 \
  --access-key AKIA_PRIMARY \
  --secret-key SECRET_PRIMARY \
  --bucket telemetry-prod \
  --ttl-secs 86400
```

Production templates for **systemd + Nginx TLS** (`deploy/shardveil-s3.service`, `deploy/nginx-shardveil-s3.conf`) and **Docker Compose** (`deploy/docker-compose.yml`) are included in the repository.

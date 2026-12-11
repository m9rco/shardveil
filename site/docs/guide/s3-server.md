---
title: "可选自建 shardveil-s3 服务端"
description: "完整 S3 REST API 清单、AWS SigV4、原子 CAS、Multipart、TTL 清理与私有部署"
---
# 可选自建 `shardveil-s3` 零知识 S3 协议中继服务端

> **定位说明（可选附加功能）**：在绝大多数点对点场景下，**无需自建服务端**——直接使用 Cloudflare R2、AWS S3、阿里云 OSS、腾讯云 COS、Backblaze B2 等公有云桶即可获得更高隐蔽性与零运维体验。  
> 仅当你处于离线内网、需要纯内存零落盘（`--ephemeral`）临时中继、或希望完全掌控其中 1 个多云分片桶时，才需要通过 `install.sh --role both` 安装本可选服务端。

`shardveil-s3` 是一个基于 Rust（`axum` + `tokio`）实现的**完整 S3 协议兼容 HTTP 服务端**。它对外完全表现为标准对象存储（支持 `aws s3 --endpoint-url`、`rclone`、`mc`、`shardveil` CLI 与 Apple 伴侣端），对内严格零知识——不持有任何通道密钥、无法解密 `.idex` 或分片内容。

---

## 完整 S3 REST API 覆盖清单

| 分类 | S3 操作 | HTTP 路由 | 关键特性 |
| --- | --- | --- | --- |
| **鉴权** | AWS Signature Version 4 | Header & Presigned Query | `AWS4-HMAC-SHA256`、`x-amz-content-sha256` 校验、±15 分钟时钟偏移、常量时间验签 |
| **服务** | `ListBuckets` | `GET /` | `ListAllMyBucketsResult` XML |
| **桶** | `CreateBucket` / `HeadBucket` / `DeleteBucket` | `PUT` / `HEAD` / `DELETE /{bucket}` | 桶名合规校验、`409 BucketNotEmpty`、`409 BucketAlreadyOwnedByYou` |
| **列举** | `ListObjectsV2` / `ListObjects` v1 | `GET /{bucket}?list-type=2` | `prefix`、`delimiter`、`max-keys`、`continuation-token`、`start-after`、`CommonPrefixes` |
| **对象写** | `PutObject` / `CopyObject` | `PUT /{bucket}/{key}` | MD5 `ETag`、`x-amz-meta-*`、**条件 CAS (`If-Match` / `If-None-Match: *`)**、`x-amz-copy-source` |
| **对象读** | `GetObject` / `HeadObject` | `GET` / `HEAD /{bucket}/{key}` | `Range: bytes=start-end` (`206 Partial Content`)、`If-None-Match` (`304 Not Modified`) |
| **删除** | `DeleteObject` / `DeleteObjects` | `DELETE` / `POST /{bucket}?delete` | 批量 XML 删除（单次最多 1000 键，适配过期分片清理） |
| **分段上传** | `Create` / `UploadPart` / `ListParts` / `ListUploads` / `Complete` / `Abort` | `?uploads` / `?partNumber&uploadId` / `?uploadId` | 完整 Multipart 生命周期、真实分段 `ETag`（`<md5_concat>-<parts>`）与条件 CAS 完成 |
| **探针** | Health Check | `GET /_shardveil/healthz` | 无需 SigV4，不与合法 S3 桶名冲突（S3 桶名禁止下划线） |

---

## 存储后端与无痕模式

1. **原子持久化文件引擎（`FsStore`，默认 `--data-dir <path>`）**
   - 对象键经 SHA-256 映射到扁平存储目录，天然免疫路径穿越攻击（`../`）。
   - 写入采用「临时文件写入 → `sync_all()` 落盘 → 原子 `rename` 覆盖」流程，配合读写锁保证 `.idex` 条件 CAS 的线性一致性。
2. **纯内存零落盘模式（`MemStore`，`--ephemeral`）**
   - 全部对象与分片仅驻留内存，进程退出后零磁盘痕迹，适合极高隐蔽性临时中继。
3. **自动 TTL 过期清扫（`--ttl-secs <seconds>`）**
   - 后台周期性自动清扫超过 TTL 的历史分片对象，同时**始终保留 `.idex` 原子指针**以维持频道连续性。

---

## 生产部署方案

### 1. Linux systemd + Nginx TLS（推荐）

将 `shardveil-s3` 绑定至本地回环 `127.0.0.1:9000`，前方使用 `deploy/nginx-shardveil-s3.conf` 终止 TLS 1.3 并原样透传 `Host` 与 `Authorization` 头（确保 AWS SigV4 逐字节一致）：

```sh
sudo install -m 755 shardveil-s3 /usr/local/bin/shardveil-s3
sudo mkdir -p /etc/shardveil /var/lib/shardveil-s3

cat <<'EOF' | sudo tee /etc/shardveil/s3.env
SHARDVEIL_S3_ACCESS_KEY=AKIA_PROD_SHARDVEIL
SHARDVEIL_S3_SECRET_KEY=replace-with-32-byte-random-secret
EOF
sudo chmod 600 /etc/shardveil/s3.env

sudo cp deploy/shardveil-s3.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shardveil-s3
```

### 2. Docker Compose 一键启动

```sh
SHARDVEIL_S3_ACCESS_KEY=shardveil \
SHARDVEIL_S3_SECRET_KEY=your-strong-secret \
docker compose -f deploy/docker-compose.yml up -d
```

### 3. 命令行参数速查

```sh
shardveil-s3 \
  --listen 127.0.0.1:9000 \
  --data-dir /var/lib/shardveil-s3 \
  --access-key AKIA_PRIMARY \
  --secret-key SECRET_PRIMARY \
  --credential AKIA_READONLY:SECRET_SECOND \
  --bucket telemetry-prod \
  --vhost-domain s3.example.com \
  --ttl-secs 86400
```

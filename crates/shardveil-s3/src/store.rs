//! Zero-Knowledge S3 Object Storage Engine (`MemStore` + atomic-rename `FsStore`).
//!
//! Guarantees:
//! - Strict conditional atomic writes (`If-Match` / `If-None-Match`) for lock-free `.idex` CAS swaps.
//! - Path-traversal-immune filesystem mapping (keys are indexed by SHA-256 hash on disk while
//!   preserving exact S3 keys and metadata in atomic sidecar files).
//! - Full S3 Multipart Upload lifecycle with real multipart ETag calculation.
//! - Optional TTL object expiration sweep for forward-stealth dead-drop hygiene.

use crate::error::S3Error;
use chrono::{DateTime, Utc};
use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use shardveil_core::sigv4::validate_bucket_name;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketSummary {
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub etag: String,
    pub size: u64,
    pub content_type: String,
    pub last_modified: DateTime<Utc>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct StoredObject {
    pub meta: ObjectMeta,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UploadedPartInfo {
    pub part_number: u32,
    pub etag: String,
    pub raw_md5: [u8; 16],
    pub size: u64,
    pub last_modified: DateTime<Utc>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MultipartUploadInfo {
    pub upload_id: String,
    pub bucket: String,
    pub key: String,
    pub content_type: String,
    pub metadata: BTreeMap<String, String>,
    pub initiated_at: DateTime<Utc>,
    pub parts: BTreeMap<u32, UploadedPartInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteCondition {
    None,
    IfNoneMatchStar,
    IfMatch(String),
}

struct BucketData {
    created_at: DateTime<Utc>,
    objects: BTreeMap<String, StoredObject>,
}

struct StoreInner {
    buckets: BTreeMap<String, BucketData>,
    uploads: BTreeMap<String, MultipartUploadInfo>,
    data_dir: Option<PathBuf>,
}

/// Thread-safe zero-knowledge S3 store backed by memory or atomic-rename filesystem persistence.
pub struct S3Store {
    inner: RwLock<StoreInner>,
}

impl S3Store {
    /// Ephemeral RAM-only zero-trace S3 store.
    pub fn in_memory() -> Self {
        Self {
            inner: RwLock::new(StoreInner {
                buckets: BTreeMap::new(),
                uploads: BTreeMap::new(),
                data_dir: None,
            }),
        }
    }

    /// Persistent filesystem-backed S3 store with atomic temp-file rename (`data_dir/buckets/...`).
    pub fn on_disk(data_dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(root.join("buckets"))?;
        std::fs::create_dir_all(root.join("staging"))?;

        let mut buckets = BTreeMap::new();
        let buckets_dir = root.join("buckets");
        for entry in std::fs::read_dir(&buckets_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if validate_bucket_name(&name).is_err() {
                continue;
            }
            let b_path = entry.path();
            let created_at = load_bucket_meta(&b_path).unwrap_or_else(Utc::now);
            let mut objects = BTreeMap::new();
            let obj_dir = b_path.join("objects");
            if obj_dir.exists() {
                for obj_ent in std::fs::read_dir(&obj_dir)? {
                    let obj_ent = obj_ent?;
                    let p = obj_ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("json")
                        && let Ok(meta_bytes) = std::fs::read(&p)
                        && let Ok(meta) = serde_json::from_slice::<ObjectMeta>(&meta_bytes)
                    {
                        let bin_path = p.with_extension("bin");
                        if let Ok(body) = std::fs::read(&bin_path) {
                            objects.insert(meta.key.clone(), StoredObject { meta, body });
                        }
                    }
                }
            }
            buckets.insert(
                name,
                BucketData {
                    created_at,
                    objects,
                },
            );
        }

        Ok(Self {
            inner: RwLock::new(StoreInner {
                buckets,
                uploads: BTreeMap::new(),
                data_dir: Some(root),
            }),
        })
    }

    pub async fn create_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        if let Err(e) = validate_bucket_name(bucket) {
            return Err(S3Error::invalid_bucket_name(bucket, e.to_string()));
        }
        let mut inner = self.inner.write().await;
        if inner.buckets.contains_key(bucket) {
            return Err(S3Error::bucket_already_exists(bucket));
        }
        let now = Utc::now();
        if let Some(root) = &inner.data_dir {
            let b_dir = root.join("buckets").join(bucket);
            std::fs::create_dir_all(b_dir.join("objects"))
                .map_err(|e| S3Error::internal(e.to_string(), format!("/{bucket}")))?;
            let meta = serde_json::json!({ "created_at": now });
            atomic_write_file(
                &root.join("staging"),
                &b_dir.join("bucket.json"),
                meta.to_string().as_bytes(),
            )
            .map_err(|e| S3Error::internal(e.to_string(), format!("/{bucket}")))?;
        }
        inner.buckets.insert(
            bucket.to_string(),
            BucketData {
                created_at: now,
                objects: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub async fn ensure_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        match self.create_bucket(bucket).await {
            Ok(()) => Ok(()),
            Err(e) if e.code == "BucketAlreadyOwnedByYou" => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn head_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        let inner = self.inner.read().await;
        if inner.buckets.contains_key(bucket) {
            Ok(())
        } else {
            Err(S3Error::no_such_bucket(bucket))
        }
    }

    pub async fn delete_bucket(&self, bucket: &str) -> Result<(), S3Error> {
        let mut inner = self.inner.write().await;
        let b = inner
            .buckets
            .get(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        if !b.objects.is_empty() {
            return Err(S3Error::bucket_not_empty(bucket));
        }
        inner.buckets.remove(bucket);
        if let Some(root) = &inner.data_dir {
            let b_dir = root.join("buckets").join(bucket);
            let _ = std::fs::remove_dir_all(b_dir);
        }
        Ok(())
    }

    pub async fn list_buckets(&self) -> Vec<BucketSummary> {
        let inner = self.inner.read().await;
        inner
            .buckets
            .iter()
            .map(|(name, b)| BucketSummary {
                name: name.clone(),
                created_at: b.created_at,
            })
            .collect()
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        content_type: String,
        metadata: BTreeMap<String, String>,
        condition: WriteCondition,
    ) -> Result<ObjectMeta, S3Error> {
        let resource = format!("/{bucket}/{key}");
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();
        let b = inner
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;

        check_write_condition(b.objects.get(key), &condition, &resource)?;

        let etag = format!("\"{}\"", hex::encode(Md5::digest(&body)));
        let meta = ObjectMeta {
            key: key.to_string(),
            etag,
            size: body.len() as u64,
            content_type,
            last_modified: Utc::now(),
            metadata,
        };

        if let Some(root) = data_dir {
            persist_object_atomic(&root, bucket, &meta, &body)
                .map_err(|e| S3Error::internal(e.to_string(), &resource))?;
        }

        b.objects.insert(
            key.to_string(),
            StoredObject {
                meta: meta.clone(),
                body,
            },
        );
        Ok(meta)
    }

    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<StoredObject, S3Error> {
        let inner = self.inner.read().await;
        let b = inner
            .buckets
            .get(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        b.objects
            .get(key)
            .cloned()
            .ok_or_else(|| S3Error::no_such_key(bucket, key))
    }

    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<ObjectMeta, S3Error> {
        let inner = self.inner.read().await;
        let b = inner
            .buckets
            .get(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        b.objects
            .get(key)
            .map(|o| o.meta.clone())
            .ok_or_else(|| S3Error::no_such_key(bucket, key))
    }

    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), S3Error> {
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();
        let b = inner
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        b.objects.remove(key);
        if let Some(root) = data_dir {
            remove_persisted_object(&root, bucket, key);
        }
        Ok(())
    }

    pub async fn delete_objects(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<Vec<String>, S3Error> {
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();
        let b = inner
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        let mut deleted = Vec::with_capacity(keys.len());
        for key in keys {
            b.objects.remove(key);
            if let Some(root) = &data_dir {
                remove_persisted_object(root, bucket, key);
            }
            deleted.push(key.clone());
        }
        Ok(deleted)
    }

    pub async fn copy_object(
        &self,
        src_bucket: &str,
        src_key: &str,
        dst_bucket: &str,
        dst_key: &str,
        condition: WriteCondition,
    ) -> Result<ObjectMeta, S3Error> {
        let resource = format!("/{dst_bucket}/{dst_key}");
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();

        let src_obj = inner
            .buckets
            .get(src_bucket)
            .ok_or_else(|| S3Error::no_such_bucket(src_bucket))?
            .objects
            .get(src_key)
            .cloned()
            .ok_or_else(|| S3Error::no_such_key(src_bucket, src_key))?;

        let dst_b = inner
            .buckets
            .get_mut(dst_bucket)
            .ok_or_else(|| S3Error::no_such_bucket(dst_bucket))?;
        check_write_condition(dst_b.objects.get(dst_key), &condition, &resource)?;

        let meta = ObjectMeta {
            key: dst_key.to_string(),
            etag: src_obj.meta.etag,
            size: src_obj.body.len() as u64,
            content_type: src_obj.meta.content_type,
            last_modified: Utc::now(),
            metadata: src_obj.meta.metadata,
        };

        if let Some(root) = data_dir {
            persist_object_atomic(&root, dst_bucket, &meta, &src_obj.body)
                .map_err(|e| S3Error::internal(e.to_string(), &resource))?;
        }
        dst_b.objects.insert(
            dst_key.to_string(),
            StoredObject {
                meta: meta.clone(),
                body: src_obj.body,
            },
        );
        Ok(meta)
    }

    pub async fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        delimiter: Option<&str>,
        start_after: Option<&str>,
        max_keys: usize,
    ) -> Result<(Vec<ObjectMeta>, Vec<String>, bool, Option<String>), S3Error> {
        let inner = self.inner.read().await;
        let b = inner
            .buckets
            .get(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;

        let limit = max_keys.clamp(1, 1000);
        let mut objects = Vec::new();
        let mut common_prefixes: BTreeSet<String> = BTreeSet::new();
        let mut is_truncated = false;
        let mut last_key: Option<String> = None;

        for (key, obj) in &b.objects {
            if !key.starts_with(prefix) {
                continue;
            }
            if let Some(after) = start_after
                && key.as_str() <= after
            {
                continue;
            }

            if let Some(delim) = delimiter
                && !delim.is_empty()
            {
                let rest = &key[prefix.len()..];
                if let Some(pos) = rest.find(delim) {
                    let cp = format!("{}{}{}", prefix, &rest[..pos], delim);
                    if !common_prefixes.contains(&cp) {
                        if objects.len() + common_prefixes.len() >= limit {
                            is_truncated = true;
                            break;
                        }
                        common_prefixes.insert(cp.clone());
                        last_key = Some(cp);
                    }
                    continue;
                }
            }

            if objects.len() + common_prefixes.len() >= limit {
                is_truncated = true;
                break;
            }
            objects.push(obj.meta.clone());
            last_key = Some(key.clone());
        }

        let next_token = if is_truncated { last_key } else { None };
        Ok((
            objects,
            common_prefixes.into_iter().collect(),
            is_truncated,
            next_token,
        ))
    }

    // --- Multipart Upload API ---

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        content_type: String,
        metadata: BTreeMap<String, String>,
    ) -> Result<String, S3Error> {
        let mut inner = self.inner.write().await;
        if !inner.buckets.contains_key(bucket) {
            return Err(S3Error::no_such_bucket(bucket));
        }
        let upload_id = Uuid::new_v4().to_string();
        inner.uploads.insert(
            upload_id.clone(),
            MultipartUploadInfo {
                upload_id: upload_id.clone(),
                bucket: bucket.to_string(),
                key: key.to_string(),
                content_type,
                metadata,
                initiated_at: Utc::now(),
                parts: BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Vec<u8>,
    ) -> Result<String, S3Error> {
        let resource = format!("/{bucket}/{key}");
        if !(1..=10_000).contains(&part_number) {
            return Err(S3Error::invalid_part(
                "Part number must be between 1 and 10000.",
                &resource,
            ));
        }
        let mut inner = self.inner.write().await;
        let up = inner
            .uploads
            .get_mut(upload_id)
            .filter(|u| u.bucket == bucket && u.key == key)
            .ok_or_else(|| S3Error::no_such_upload(&resource))?;

        let raw_md5: [u8; 16] = Md5::digest(&body).into();
        let etag = format!("\"{}\"", hex::encode(raw_md5));
        up.parts.insert(
            part_number,
            UploadedPartInfo {
                part_number,
                etag: etag.clone(),
                raw_md5,
                size: body.len() as u64,
                last_modified: Utc::now(),
                body,
            },
        );
        Ok(etag)
    }

    pub async fn list_parts(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<Vec<UploadedPartInfo>, S3Error> {
        let resource = format!("/{bucket}/{key}");
        let inner = self.inner.read().await;
        let up = inner
            .uploads
            .get(upload_id)
            .filter(|u| u.bucket == bucket && u.key == key)
            .ok_or_else(|| S3Error::no_such_upload(&resource))?;
        Ok(up.parts.values().cloned().collect())
    }

    pub async fn list_multipart_uploads(
        &self,
        bucket: &str,
    ) -> Result<Vec<MultipartUploadInfo>, S3Error> {
        let inner = self.inner.read().await;
        if !inner.buckets.contains_key(bucket) {
            return Err(S3Error::no_such_bucket(bucket));
        }
        Ok(inner
            .uploads
            .values()
            .filter(|u| u.bucket == bucket)
            .cloned()
            .collect())
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        requested_parts: &[(u32, String)],
        condition: WriteCondition,
    ) -> Result<ObjectMeta, S3Error> {
        let resource = format!("/{bucket}/{key}");
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();

        // Validate upload exists & verify all parts before removing
        let up = inner
            .uploads
            .get(upload_id)
            .filter(|u| u.bucket == bucket && u.key == key)
            .ok_or_else(|| S3Error::no_such_upload(&resource))?;

        let mut prev_num = 0u32;
        let mut total_size = 0usize;
        for (part_num, req_etag) in requested_parts {
            if *part_num <= prev_num {
                return Err(S3Error::invalid_part(
                    "Parts must be listed in ascending order.",
                    &resource,
                ));
            }
            prev_num = *part_num;
            let stored_part = up.parts.get(part_num).ok_or_else(|| {
                S3Error::invalid_part(format!("Part {part_num} not found"), &resource)
            })?;
            if normalize_etag(&stored_part.etag) != normalize_etag(req_etag) {
                return Err(S3Error::invalid_part(
                    format!("ETag mismatch for part {part_num}"),
                    &resource,
                ));
            }
            total_size += stored_part.body.len();
        }

        // Check destination bucket & CAS condition before committing
        {
            let b = inner
                .buckets
                .get(bucket)
                .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
            check_write_condition(b.objects.get(key), &condition, &resource)?;
        }

        let up = inner
            .uploads
            .remove(upload_id)
            .ok_or_else(|| S3Error::no_such_upload(&resource))?;

        let mut assembled = Vec::with_capacity(total_size);
        let mut md5_concat = Md5::new();
        for (part_num, _) in requested_parts {
            let p = &up.parts[part_num];
            assembled.extend_from_slice(&p.body);
            md5_concat.update(p.raw_md5);
        }
        let multipart_etag = format!(
            "\"{}-{}\"",
            hex::encode(md5_concat.finalize()),
            requested_parts.len()
        );

        let meta = ObjectMeta {
            key: key.to_string(),
            etag: multipart_etag,
            size: assembled.len() as u64,
            content_type: up.content_type,
            last_modified: Utc::now(),
            metadata: up.metadata,
        };

        if let Some(root) = data_dir {
            persist_object_atomic(&root, bucket, &meta, &assembled)
                .map_err(|e| S3Error::internal(e.to_string(), &resource))?;
        }

        let b = inner
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| S3Error::no_such_bucket(bucket))?;
        b.objects.insert(
            key.to_string(),
            StoredObject {
                meta: meta.clone(),
                body: assembled,
            },
        );
        Ok(meta)
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<(), S3Error> {
        let resource = format!("/{bucket}/{key}");
        let mut inner = self.inner.write().await;
        let matches = inner
            .uploads
            .get(upload_id)
            .is_some_and(|u| u.bucket == bucket && u.key == key);
        if !matches {
            return Err(S3Error::no_such_upload(&resource));
        }
        inner.uploads.remove(upload_id);
        Ok(())
    }

    /// Reap expired shard objects older than `ttl` (preserves `.idex` atomic pointers!).
    pub async fn sweep_expired(&self, ttl: Duration) -> usize {
        let cutoff = Utc::now() - chrono::Duration::from_std(ttl).unwrap_or_default();
        let mut inner = self.inner.write().await;
        let data_dir = inner.data_dir.clone();
        let mut removed = 0usize;

        for (bucket_name, b) in &mut inner.buckets {
            let expired_keys: Vec<String> = b
                .objects
                .iter()
                .filter(|(k, obj)| !k.ends_with(".idex") && obj.meta.last_modified < cutoff)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_keys {
                b.objects.remove(&k);
                if let Some(root) = &data_dir {
                    remove_persisted_object(root, bucket_name, &k);
                }
                removed += 1;
            }
        }
        removed
    }
}

pub fn normalize_etag(etag: &str) -> &str {
    etag.trim().trim_matches('"')
}

fn check_write_condition(
    existing: Option<&StoredObject>,
    condition: &WriteCondition,
    resource: &str,
) -> Result<(), S3Error> {
    match condition {
        WriteCondition::None => Ok(()),
        WriteCondition::IfNoneMatchStar => {
            if existing.is_some() {
                Err(S3Error::precondition_failed(resource))
            } else {
                Ok(())
            }
        }
        WriteCondition::IfMatch(expected) => match existing {
            Some(cur) if normalize_etag(&cur.meta.etag) == normalize_etag(expected) => Ok(()),
            _ => Err(S3Error::precondition_failed(resource)),
        },
    }
}

fn object_disk_stem(root: &Path, bucket: &str, key: &str) -> PathBuf {
    let key_hash = hex::encode(Sha256::digest(key.as_bytes()));
    root.join("buckets")
        .join(bucket)
        .join("objects")
        .join(key_hash)
}

fn persist_object_atomic(
    root: &Path,
    bucket: &str,
    meta: &ObjectMeta,
    body: &[u8],
) -> anyhow::Result<()> {
    let staging = root.join("staging");
    let stem = object_disk_stem(root, bucket, &meta.key);
    let bin_path = stem.with_extension("bin");
    let meta_path = stem.with_extension("json");
    atomic_write_file(&staging, &bin_path, body)?;
    let meta_bytes = serde_json::to_vec(meta)?;
    atomic_write_file(&staging, &meta_path, &meta_bytes)?;
    Ok(())
}

fn remove_persisted_object(root: &Path, bucket: &str, key: &str) {
    let stem = object_disk_stem(root, bucket, key);
    let _ = std::fs::remove_file(stem.with_extension("bin"));
    let _ = std::fs::remove_file(stem.with_extension("json"));
}

fn atomic_write_file(staging_dir: &Path, dst: &Path, data: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = staging_dir.join(format!("tmp-{}", Uuid::new_v4()));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    // Retry briefly on transient Windows ERROR_SHARING_VIOLATION / AV scan locks.
    let mut last_err = None;
    for attempt in 0..5 {
        match std::fs::rename(&tmp, dst) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.expect("rename failed").into())
}

fn load_bucket_meta(bucket_dir: &Path) -> Option<DateTime<Utc>> {
    let bytes = std::fs::read(bucket_dir.join("bucket.json")).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let s = val.get("created_at")?.as_str()?;
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

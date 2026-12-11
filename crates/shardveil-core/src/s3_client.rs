//! Full S3 REST Protocol Client over `reqwest` + AWS Signature Version 4.
//!
//! Interoperates seamlessly with BOTH our self-hosted `shardveil-s3` server AND third-party
//! S3-compatible services (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Aliyun OSS, Tencent COS).
//!
//! Supported S3 APIs:
//! - `CreateBucket`, `HeadBucket`, `DeleteBucket`, `ListBuckets`
//! - `PutObject` (with conditional CAS `If-Match` / `If-None-Match` + custom `x-amz-meta-*`)
//! - `GetObject` (full & byte-range `Range: bytes=start-end`, conditional `If-None-Match`)
//! - `HeadObject`, `DeleteObject`, `DeleteObjects` (batch XML delete), `CopyObject`
//! - `ListObjectsV2` (prefix, delimiter, pagination)
//! - Multipart Upload (`CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`)
//! - Automatic multipart threshold switching & jittered retry on 429/500/503.

use crate::pacing::{DynamicRateConfig, DynamicRateController};
use crate::sigv4::{aws_uri_encode, sha256_hex, sign_request_v4};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose};
use chrono::Utc;
use md5::{Digest as Md5Digest, Md5};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

pub const DEFAULT_MULTIPART_THRESHOLD: usize = 5 * 1024 * 1024; // 5 MiB
pub const DEFAULT_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024; // 5 MiB (S3 minimum part size)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    /// `true` = `http://host/bucket/key` (MinIO / shardveil-s3 / local);
    /// `false` = `https://bucket.host/key` (virtual-host-style AWS S3 / OSS / COS).
    #[serde(default = "default_path_style")]
    pub force_path_style: bool,
    #[serde(default = "default_mp_threshold")]
    pub multipart_threshold: usize,
    #[serde(default = "default_mp_part_size")]
    pub multipart_part_size: usize,
}

fn default_path_style() -> bool {
    true
}
fn default_mp_threshold() -> usize {
    DEFAULT_MULTIPART_THRESHOLD
}
fn default_mp_part_size() -> usize {
    DEFAULT_MULTIPART_PART_SIZE
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    None,
    /// `If-None-Match: *` — atomic genesis create (fails with `PreconditionFailed` if exists).
    IfNoneMatchStar,
    /// `If-Match: "<etag>"` — atomic Compare-And-Swap (CAS) update.
    IfMatch(String),
}

#[derive(Debug, Clone)]
pub struct S3Object {
    pub key: String,
    pub body: Vec<u8>,
    pub etag: String,
    pub content_type: Option<String>,
    pub content_length: usize,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct HeadObjectResult {
    pub etag: String,
    pub content_length: u64,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified: String,
}

#[derive(Debug, Clone)]
pub struct ListObjectsV2Result {
    pub objects: Vec<ListedObject>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcomeStatus {
    CreatedOrUpdated,
    PreconditionFailed,
}

#[derive(Debug, Clone)]
pub struct PutOutcome {
    pub status: PutOutcomeStatus,
    pub etag: String,
}

#[derive(Clone)]
pub struct S3Client {
    cfg: S3Config,
    http: Client,
    base_url: Url,
    rate: DynamicRateController,
}

impl S3Client {
    pub fn new(cfg: S3Config) -> Result<Self> {
        Self::with_rate_config(cfg, DynamicRateConfig::unlimited())
    }

    pub fn with_rate_config(cfg: S3Config, rate_cfg: DynamicRateConfig) -> Result<Self> {
        let base_url = Url::parse(&cfg.endpoint)
            .with_context(|| format!("invalid S3 endpoint URL '{}'", cfg.endpoint))?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .context("build reqwest S3 HTTP client")?;
        Ok(Self {
            cfg,
            http,
            base_url,
            rate: DynamicRateController::new(rate_cfg),
        })
    }

    pub fn config(&self) -> &S3Config {
        &self.cfg
    }

    pub fn rate_controller(&self) -> &DynamicRateController {
        &self.rate
    }

    fn build_target(
        &self,
        bucket: Option<&str>,
        key: Option<&str>,
        query: &str,
    ) -> Result<(Url, String, String)> {
        let mut url = self.base_url.clone();
        let base_host = url
            .host_str()
            .ok_or_else(|| anyhow!("S3 endpoint missing host"))?
            .to_string();
        let port = url.port();

        let (host_header, raw_path) = match (bucket, self.cfg.force_path_style) {
            (Some(b), false) => {
                let vhost = format!("{b}.{base_host}");
                url.set_host(Some(&vhost))
                    .map_err(|_| anyhow!("invalid virtual host {vhost}"))?;
                let host_hdr = match port {
                    Some(p) => format!("{vhost}:{p}"),
                    None => vhost,
                };
                let p = match key {
                    Some(k) => format!("/{}", encode_key_path(k)),
                    None => "/".to_string(),
                };
                (host_hdr, p)
            }
            (Some(b), true) => {
                let host_hdr = match port {
                    Some(p) => format!("{base_host}:{p}"),
                    None => base_host,
                };
                let p = match key {
                    Some(k) => format!("/{}/{}", aws_uri_encode(b), encode_key_path(k)),
                    None => format!("/{}", aws_uri_encode(b)),
                };
                (host_hdr, p)
            }
            (None, _) => {
                let host_hdr = match port {
                    Some(p) => format!("{base_host}:{p}"),
                    None => base_host,
                };
                (host_hdr, "/".to_string())
            }
        };

        url.set_path(&raw_path);
        if query.is_empty() {
            url.set_query(None);
        } else {
            url.set_query(Some(query));
        }

        Ok((url, host_header, raw_path))
    }

    async fn send_signed(
        &self,
        method: Method,
        bucket: Option<&str>,
        key: Option<&str>,
        query: &str,
        extra_headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<reqwest::Response> {
        let (url, host_header, raw_path) = self.build_target(bucket, key, query)?;
        let payload_hash = sha256_hex(&body);
        let max_retries = 4usize;

        for attempt in 0..max_retries {
            self.rate.acquire(body.len() as u64).await;
            let started = std::time::Instant::now();

            let signed = sign_request_v4(
                method.as_str(),
                &raw_path,
                query,
                &host_header,
                &extra_headers,
                &payload_hash,
                &self.cfg.access_key,
                &self.cfg.secret_key,
                &self.cfg.region,
                Utc::now(),
            );

            let mut req = self.http.request(method.clone(), url.clone());
            req = req
                .header("host", &host_header)
                .header("x-amz-date", &signed.amz_date)
                .header("x-amz-content-sha256", &signed.content_sha256)
                .header("authorization", &signed.authorization);
            for (k, v) in &extra_headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if !body.is_empty() || method == Method::PUT || method == Method::POST {
                req = req.body(body.clone());
            }

            let resp = req
                .send()
                .await
                .with_context(|| format!("S3 {method} {raw_path} transport error"))?;

            let status = resp.status();
            let rtt = started.elapsed();

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                self.rate.record_throttle(retry_after).await;
                if attempt + 1 < max_retries {
                    let backoff = retry_after
                        .unwrap_or_else(|| Duration::from_millis(120 * (1u64 << attempt)));
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                return Ok(resp);
            }
            if status == StatusCode::INTERNAL_SERVER_ERROR && attempt + 1 < max_retries {
                let backoff = Duration::from_millis(100 * (1u64 << attempt));
                tokio::time::sleep(backoff).await;
                continue;
            }

            let resp_bytes = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            self.rate
                .record_success(rtt, (body.len() as u64).saturating_add(resp_bytes))
                .await;
            return Ok(resp);
        }

        bail!("S3 {method} {raw_path} exhausted retries")
    }

    pub async fn ensure_bucket(&self) -> Result<()> {
        if self.head_bucket().await? {
            return Ok(());
        }
        self.create_bucket().await
    }

    pub async fn create_bucket(&self) -> Result<()> {
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&self.cfg.bucket),
                None,
                "",
                vec![],
                vec![],
            )
            .await?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::CONFLICT {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        bail!("S3 CreateBucket failed ({status}): {body}")
    }

    pub async fn head_bucket(&self) -> Result<bool> {
        let resp = self
            .send_signed(
                Method::HEAD,
                Some(&self.cfg.bucket),
                None,
                "",
                vec![],
                vec![],
            )
            .await?;
        match resp.status() {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            other => bail!("S3 HeadBucket failed ({other})"),
        }
    }

    pub async fn delete_bucket(&self) -> Result<()> {
        let resp = self
            .send_signed(
                Method::DELETE,
                Some(&self.cfg.bucket),
                None,
                "",
                vec![],
                vec![],
            )
            .await?;
        ensure!(
            resp.status().is_success(),
            "S3 DeleteBucket failed ({}): {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
        Ok(())
    }

    pub async fn list_buckets(&self) -> Result<Vec<String>> {
        let resp = self
            .send_signed(Method::GET, None, None, "", vec![], vec![])
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        ensure!(
            status.is_success(),
            "S3 ListBuckets failed ({status}): {text}"
        );
        parse_xml_tag_values(&text, "Name")
    }

    /// Put an object to S3, automatically using Multipart Upload if `body.len() >= multipart_threshold`
    /// and `condition == PutCondition::None`.
    pub async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        condition: PutCondition,
        metadata: &BTreeMap<String, String>,
    ) -> Result<PutOutcome> {
        if body.len() >= self.cfg.multipart_threshold && condition == PutCondition::None {
            let etag = self
                .put_object_multipart(key, &body, content_type, metadata)
                .await?;
            return Ok(PutOutcome {
                status: PutOutcomeStatus::CreatedOrUpdated,
                etag,
            });
        }

        let mut headers = vec![("content-type".to_string(), content_type.to_string())];
        match &condition {
            PutCondition::None => {}
            PutCondition::IfNoneMatchStar => {
                headers.push(("if-none-match".to_string(), "*".to_string()));
            }
            PutCondition::IfMatch(etag) => {
                headers.push(("if-match".to_string(), etag.clone()));
            }
        }
        for (k, v) in metadata {
            headers.push((format!("x-amz-meta-{}", k.to_ascii_lowercase()), v.clone()));
        }

        let resp = self
            .send_signed(
                Method::PUT,
                Some(&self.cfg.bucket),
                Some(key),
                "",
                headers,
                body,
            )
            .await?;
        let status = resp.status();
        if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
            return Ok(PutOutcome {
                status: PutOutcomeStatus::PreconditionFailed,
                etag: String::new(),
            });
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 PutObject '{key}' failed ({status}): {text}");
        }
        Ok(PutOutcome {
            status: PutOutcomeStatus::CreatedOrUpdated,
            etag,
        })
    }

    /// Execute a full S3 Multipart Upload (`CreateMultipartUpload` -> `UploadPart` -> `CompleteMultipartUpload`),
    /// aborting cleanly on any failure.
    pub async fn put_object_multipart(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        metadata: &BTreeMap<String, String>,
    ) -> Result<String> {
        let mut init_headers = vec![("content-type".to_string(), content_type.to_string())];
        for (k, v) in metadata {
            init_headers.push((format!("x-amz-meta-{}", k.to_ascii_lowercase()), v.clone()));
        }
        let init_resp = self
            .send_signed(
                Method::POST,
                Some(&self.cfg.bucket),
                Some(key),
                "uploads=",
                init_headers,
                vec![],
            )
            .await?;
        let init_status = init_resp.status();
        let init_xml = init_resp.text().await?;
        ensure!(
            init_status.is_success(),
            "S3 CreateMultipartUpload failed ({init_status}): {init_xml}"
        );
        let upload_id = parse_xml_first_tag(&init_xml, "UploadId")?
            .ok_or_else(|| anyhow!("missing UploadId in CreateMultipartUpload XML"))?;

        let part_size = self.cfg.multipart_part_size.max(1024);
        let mut completed_parts: Vec<(u32, String)> = Vec::new();

        for (idx, chunk) in body.chunks(part_size).enumerate() {
            let part_num = (idx + 1) as u32;
            let q = format!(
                "partNumber={part_num}&uploadId={}",
                aws_uri_encode(&upload_id)
            );
            let resp = self
                .send_signed(
                    Method::PUT,
                    Some(&self.cfg.bucket),
                    Some(key),
                    &q,
                    vec![],
                    chunk.to_vec(),
                )
                .await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    let etag = r
                        .headers()
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    completed_parts.push((part_num, etag));
                }
                Ok(r) => {
                    let st = r.status();
                    let err_txt = r.text().await.unwrap_or_default();
                    let _ = self.abort_multipart_upload(key, &upload_id).await;
                    bail!("S3 UploadPart {part_num} failed ({st}): {err_txt}");
                }
                Err(e) => {
                    let _ = self.abort_multipart_upload(key, &upload_id).await;
                    return Err(e);
                }
            }
        }

        // CompleteMultipartUpload XML
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in &completed_parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{num}</PartNumber><ETag>{}</ETag></Part>",
                xml_escape(etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");

        let q = format!("uploadId={}", aws_uri_encode(&upload_id));
        let comp_resp = self
            .send_signed(
                Method::POST,
                Some(&self.cfg.bucket),
                Some(key),
                &q,
                vec![("content-type".into(), "application/xml".into())],
                xml.into_bytes(),
            )
            .await?;
        let comp_status = comp_resp.status();
        let comp_xml = comp_resp.text().await?;
        ensure!(
            comp_status.is_success(),
            "S3 CompleteMultipartUpload failed ({comp_status}): {comp_xml}"
        );
        let etag = parse_xml_first_tag(&comp_xml, "ETag")?.unwrap_or_default();
        Ok(etag)
    }

    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<()> {
        let q = format!("uploadId={}", aws_uri_encode(upload_id));
        let resp = self
            .send_signed(
                Method::DELETE,
                Some(&self.cfg.bucket),
                Some(key),
                &q,
                vec![],
                vec![],
            )
            .await?;
        ensure!(
            resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND,
            "S3 AbortMultipartUpload failed ({})",
            resp.status()
        );
        Ok(())
    }

    /// Fetch an object (returns `Ok(None)` if 404 Not Found).
    pub async fn get_object(&self, key: &str) -> Result<Option<S3Object>> {
        self.get_object_with_options(key, None, None).await
    }

    /// Fetch an object with optional byte range (`start..=end`) and/or `If-None-Match` ETag.
    /// Returns `Ok(None)` on 404 Not Found or 304 Not Modified.
    pub async fn get_object_with_options(
        &self,
        key: &str,
        byte_range: Option<(u64, u64)>,
        if_none_match: Option<&str>,
    ) -> Result<Option<S3Object>> {
        let mut headers = Vec::new();
        if let Some((start, end)) = byte_range {
            headers.push(("range".to_string(), format!("bytes={start}-{end}")));
        }
        if let Some(etag) = if_none_match {
            headers.push(("if-none-match".to_string(), etag.to_string()));
        }

        let resp = self
            .send_signed(
                Method::GET,
                Some(&self.cfg.bucket),
                Some(key),
                "",
                headers,
                vec![],
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND || status == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 GetObject '{key}' failed ({status}): {text}");
        }

        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let mut metadata = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Some(meta_k) = name.as_str().strip_prefix("x-amz-meta-")
                && let Ok(v) = val.to_str()
            {
                metadata.insert(meta_k.to_string(), v.to_string());
            }
        }
        let body = resp.bytes().await?.to_vec();
        let content_length = body.len();
        Ok(Some(S3Object {
            key: key.to_string(),
            body,
            etag,
            content_type,
            content_length,
            metadata,
        }))
    }

    pub async fn head_object(&self, key: &str) -> Result<Option<HeadObjectResult>> {
        let resp = self
            .send_signed(
                Method::HEAD,
                Some(&self.cfg.bucket),
                Some(key),
                "",
                vec![],
                vec![],
            )
            .await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            status.is_success(),
            "S3 HeadObject '{key}' failed ({status})"
        );

        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_length = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let mut metadata = BTreeMap::new();
        for (name, val) in resp.headers() {
            if let Some(meta_k) = name.as_str().strip_prefix("x-amz-meta-")
                && let Ok(v) = val.to_str()
            {
                metadata.insert(meta_k.to_string(), v.to_string());
            }
        }
        Ok(Some(HeadObjectResult {
            etag,
            content_length,
            content_type,
            metadata,
        }))
    }

    pub async fn delete_object(&self, key: &str) -> Result<()> {
        let resp = self
            .send_signed(
                Method::DELETE,
                Some(&self.cfg.bucket),
                Some(key),
                "",
                vec![],
                vec![],
            )
            .await?;
        ensure!(
            resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND,
            "S3 DeleteObject '{key}' failed ({})",
            resp.status()
        );
        Ok(())
    }

    /// Batch delete objects via S3 `POST /{bucket}?delete` (`DeleteObjects` XML).
    pub async fn delete_objects(&self, keys: &[String]) -> Result<usize> {
        if keys.is_empty() {
            return Ok(0);
        }
        let mut total_deleted = 0;
        for chunk in keys.chunks(1000) {
            let mut xml = String::from("<Delete><Quiet>false</Quiet>");
            for key in chunk {
                xml.push_str(&format!("<Object><Key>{}</Key></Object>", xml_escape(key)));
            }
            xml.push_str("</Delete>");
            let body = xml.into_bytes();
            let content_md5 = general_purpose::STANDARD.encode(Md5::digest(&body));

            let resp = self
                .send_signed(
                    Method::POST,
                    Some(&self.cfg.bucket),
                    None,
                    "delete=",
                    vec![
                        ("content-type".into(), "application/xml".into()),
                        ("content-md5".into(), content_md5),
                    ],
                    body,
                )
                .await?;
            let status = resp.status();
            let resp_xml = resp.text().await?;
            ensure!(
                status.is_success(),
                "S3 DeleteObjects failed ({status}): {resp_xml}"
            );
            total_deleted += parse_xml_tag_values(&resp_xml, "Key")?.len();
        }
        Ok(total_deleted)
    }

    pub async fn copy_object(&self, src_key: &str, dst_key: &str) -> Result<String> {
        let copy_src = format!(
            "/{}/{}",
            aws_uri_encode(&self.cfg.bucket),
            encode_key_path(src_key)
        );
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&self.cfg.bucket),
                Some(dst_key),
                "",
                vec![("x-amz-copy-source".into(), copy_src)],
                vec![],
            )
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        ensure!(
            status.is_success(),
            "S3 CopyObject failed ({status}): {text}"
        );
        Ok(parse_xml_first_tag(&text, "ETag")?.unwrap_or_default())
    }

    pub async fn list_objects_v2(
        &self,
        prefix: Option<&str>,
        delimiter: Option<&str>,
        max_keys: Option<u32>,
        continuation_token: Option<&str>,
    ) -> Result<ListObjectsV2Result> {
        let mut params = vec!["list-type=2".to_string()];
        if let Some(p) = prefix {
            params.push(format!("prefix={}", aws_uri_encode(p)));
        }
        if let Some(d) = delimiter {
            params.push(format!("delimiter={}", aws_uri_encode(d)));
        }
        if let Some(m) = max_keys {
            params.push(format!("max-keys={m}"));
        }
        if let Some(ct) = continuation_token {
            params.push(format!("continuation-token={}", aws_uri_encode(ct)));
        }
        let query = params.join("&");

        let resp = self
            .send_signed(
                Method::GET,
                Some(&self.cfg.bucket),
                None,
                &query,
                vec![],
                vec![],
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await?;
        ensure!(
            status.is_success(),
            "S3 ListObjectsV2 failed ({status}): {xml}"
        );
        parse_list_objects_v2_xml(&xml)
    }
}

fn encode_key_path(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(aws_uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_xml_first_tag(xml: &str, tag: &str) -> Result<Option<String>> {
    let vals = parse_xml_tag_values(xml, tag)?;
    Ok(vals.into_iter().next())
}

fn parse_xml_tag_values(xml: &str, target_tag: &str) -> Result<Vec<String>> {
    let mut reader = Reader::from_str(xml);
    let mut out = Vec::new();
    let mut in_tag = false;
    let mut current = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == target_tag {
                    in_tag = true;
                    current.clear();
                }
            }
            Ok(Event::Text(t)) if in_tag => {
                current.push_str(&t.unescape().context("XML unescape")?);
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == target_tag && in_tag {
                    out.push(current.clone());
                    in_tag = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("XML parse error: {e}"),
            _ => {}
        }
    }
    Ok(out)
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListObjectsV2Result> {
    let mut reader = Reader::from_str(xml);
    let mut objects = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut is_truncated = false;
    let mut next_continuation_token = None;

    let mut in_contents = false;
    let mut in_common_prefix = false;
    let mut cur_tag = String::new();

    let mut cur_key = String::new();
    let mut cur_size: u64 = 0;
    let mut cur_etag = String::new();
    let mut cur_lm = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size = 0;
                    cur_etag.clear();
                    cur_lm.clear();
                } else if name == "CommonPrefixes" {
                    in_common_prefix = true;
                }
                cur_tag = name;
            }
            Ok(Event::Text(t)) => {
                let txt = t.unescape().context("XML unescape")?.into_owned();
                if in_contents {
                    match cur_tag.as_str() {
                        "Key" => cur_key.push_str(&txt),
                        "Size" => cur_size = txt.trim().parse().unwrap_or(0),
                        "ETag" => cur_etag.push_str(&txt),
                        "LastModified" => cur_lm.push_str(&txt),
                        _ => {}
                    }
                } else if in_common_prefix {
                    if cur_tag == "Prefix" {
                        common_prefixes.push(txt);
                    }
                } else {
                    match cur_tag.as_str() {
                        "IsTruncated" => is_truncated = txt.eq_ignore_ascii_case("true"),
                        "NextContinuationToken" => next_continuation_token = Some(txt),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Contents" && in_contents {
                    objects.push(ListedObject {
                        key: cur_key.clone(),
                        size: cur_size,
                        etag: cur_etag.clone(),
                        last_modified: cur_lm.clone(),
                    });
                    in_contents = false;
                } else if name == "CommonPrefixes" {
                    in_common_prefix = false;
                }
                cur_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("ListObjectsV2 XML parse error: {e}"),
            _ => {}
        }
    }

    Ok(ListObjectsV2Result {
        objects,
        common_prefixes,
        is_truncated,
        next_continuation_token,
    })
}

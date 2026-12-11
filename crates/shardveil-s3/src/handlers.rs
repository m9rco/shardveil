//! Complete S3 REST API HTTP handlers with AWS Signature Version 4 verification.

use crate::error::S3Error;
use crate::store::{ObjectMeta, S3Store, WriteCondition, normalize_etag};
use crate::xml::{
    parse_complete_multipart_xml, parse_delete_objects_xml, render_complete_multipart,
    render_copy_object_result, render_delete_objects_result, render_initiate_multipart,
    render_list_buckets, render_list_multipart_uploads, render_list_objects_v1,
    render_list_objects_v2, render_list_parts,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use percent_encoding::percent_decode_str;
use shardveil_core::sigv4::{VerifyFailure, parse_incoming_sigv4, verify_request_v4};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<S3Store>,
    /// Map of `access_key_id -> secret_access_key`.
    pub credentials: Arc<HashMap<String, String>>,
    /// Optional base domain for virtual-host-style bucket routing (e.g. `"s3.example.com"`).
    pub virtual_host_domain: Option<String>,
    /// Allow unauthenticated requests (disabled by default; strictly for dev/diagnostics).
    pub allow_anonymous: bool,
}

pub async fn dispatch_s3(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_path = uri.path();
    let raw_query = uri.query().unwrap_or("");

    // Built-in lightweight health endpoint (does not shadow valid S3 bucket names because '_' is invalid in S3 buckets).
    if method == Method::GET && raw_path == "/_shardveil/healthz" {
        return (StatusCode::OK, "ok\n").into_response();
    }

    // 1. Authenticate AWS SigV4 (header or presigned query) unless explicitly anonymous.
    if !state.allow_anonymous
        && let Err(err) = authenticate_sigv4(&state, &method, raw_path, raw_query, &headers, &body)
    {
        return err.into_response();
    }

    // 2. Resolve (bucket, key) supporting both virtual-host-style and path-style requests.
    let (bucket, key) = resolve_bucket_and_key(&state, &headers, raw_path);
    let query_params = parse_query(raw_query);

    let result = match (bucket, key) {
        (None, _) => handle_service(&state, method).await,
        (Some(bucket), None) => handle_bucket(&state, method, &bucket, &query_params, &body).await,
        (Some(bucket), Some(key)) => {
            handle_object(&state, method, &bucket, &key, &query_params, &headers, body).await
        }
    };

    match result {
        Ok(mut resp) => {
            let req_id = Uuid::new_v4().to_string();
            if let Ok(v) = HeaderValue::from_str(&req_id) {
                resp.headers_mut().insert("x-amz-request-id", v);
            }
            resp
        }
        Err(err) => err.into_response(),
    }
}

fn authenticate_sigv4(
    state: &AppState,
    method: &Method,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), S3Error> {
    let hdr_pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();

    let parsed = match parse_incoming_sigv4(&hdr_pairs, raw_query) {
        Ok(p) => p,
        Err(VerifyFailure::MissingAuth) => {
            return Err(S3Error::access_denied(
                "Missing AWS Signature Version 4 authentication.",
                raw_path,
            ));
        }
        Err(_) => {
            return Err(S3Error::access_denied(
                "Malformed AWS Signature Version 4 credentials.",
                raw_path,
            ));
        }
    };

    let Some(secret_key) = state.credentials.get(&parsed.access_key) else {
        return Err(S3Error::invalid_access_key(raw_path));
    };

    match verify_request_v4(
        method.as_str(),
        raw_path,
        raw_query,
        &hdr_pairs,
        body,
        &parsed,
        secret_key,
        Utc::now(),
    ) {
        Ok(()) => Ok(()),
        Err(VerifyFailure::RequestTimeTooSkewed) => Err(S3Error::request_time_too_skewed(raw_path)),
        Err(VerifyFailure::PayloadHashMismatch) => Err(S3Error::content_sha256_mismatch(raw_path)),
        Err(_) => Err(S3Error::signature_mismatch(raw_path)),
    }
}

fn resolve_bucket_and_key(
    state: &AppState,
    headers: &HeaderMap,
    raw_path: &str,
) -> (Option<String>, Option<String>) {
    // Check virtual-host-style routing first if configured
    if let Some(base_domain) = &state.virtual_host_domain
        && let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok())
    {
        let host_no_port = host_val.split(':').next().unwrap_or(host_val);
        let suffix = format!(".{base_domain}");
        if let Some(sub) = host_no_port.strip_suffix(&suffix)
            && !sub.is_empty()
            && !sub.contains('/')
        {
            let trimmed = raw_path.trim_start_matches('/');
            let key = if trimmed.is_empty() {
                None
            } else {
                Some(decode_path(trimmed))
            };
            return (Some(sub.to_string()), key);
        }
    }

    // Path-style routing: `/` or `/{bucket}` or `/{bucket}/{key...}`
    let trimmed = raw_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return (None, None);
    }
    match trimmed.split_once('/') {
        None => (Some(decode_path(trimmed)), None),
        Some((b, k)) => {
            let bucket = decode_path(b);
            let key = if k.is_empty() {
                None
            } else {
                Some(decode_path(k))
            };
            (Some(bucket), key)
        }
    }
}

fn decode_path(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn parse_query(raw_query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(decode_path(k), decode_path(v));
    }
    map
}

async fn handle_service(state: &AppState, method: Method) -> Result<Response, S3Error> {
    match method {
        Method::GET => {
            let buckets = state.store.list_buckets().await;
            let xml = render_list_buckets(&buckets);
            Ok(xml_response(StatusCode::OK, xml))
        }
        _ => Err(S3Error::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "The specified method is not allowed against the service root.",
            "/",
        )),
    }
}

async fn handle_bucket(
    state: &AppState,
    method: Method,
    bucket: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<Response, S3Error> {
    let resource = format!("/{bucket}");
    match method {
        Method::PUT => {
            state.store.create_bucket(bucket).await?;
            let mut resp = StatusCode::OK.into_response();
            if let Ok(loc) = HeaderValue::from_str(&resource) {
                resp.headers_mut().insert(header::LOCATION, loc);
            }
            Ok(resp)
        }
        Method::HEAD => {
            state.store.head_bucket(bucket).await?;
            Ok(StatusCode::OK.into_response())
        }
        Method::DELETE => {
            state.store.delete_bucket(bucket).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Method::POST if query.contains_key("delete") => {
            let (keys, quiet) = parse_delete_objects_xml(body, &resource)?;
            let deleted = state.store.delete_objects(bucket, &keys).await?;
            let xml = render_delete_objects_result(&deleted, quiet);
            Ok(xml_response(StatusCode::OK, xml))
        }
        Method::GET if query.contains_key("uploads") => {
            let uploads = state.store.list_multipart_uploads(bucket).await?;
            let xml = render_list_multipart_uploads(bucket, &uploads);
            Ok(xml_response(StatusCode::OK, xml))
        }
        Method::GET => {
            let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
            let delimiter = query
                .get("delimiter")
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            let max_keys: usize = query
                .get("max-keys")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1000);

            if query.get("list-type").map(String::as_str) == Some("2") {
                let continuation = query
                    .get("continuation-token")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let start_after = continuation.or_else(|| {
                    query
                        .get("start-after")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                });
                let (objects, cps, truncated, next_tok) = state
                    .store
                    .list_objects(bucket, prefix, delimiter, start_after, max_keys)
                    .await?;
                let xml = render_list_objects_v2(
                    bucket,
                    prefix,
                    delimiter,
                    max_keys,
                    continuation,
                    next_tok.as_deref(),
                    truncated,
                    &objects,
                    &cps,
                );
                Ok(xml_response(StatusCode::OK, xml))
            } else {
                let marker = query
                    .get("marker")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                let (objects, cps, truncated, next_marker) = state
                    .store
                    .list_objects(bucket, prefix, delimiter, marker, max_keys)
                    .await?;
                let xml = render_list_objects_v1(
                    bucket,
                    prefix,
                    delimiter,
                    marker,
                    next_marker.as_deref(),
                    max_keys,
                    truncated,
                    &objects,
                    &cps,
                );
                Ok(xml_response(StatusCode::OK, xml))
            }
        }
        _ => Err(S3Error::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "Method not allowed on bucket resource.",
            resource,
        )),
    }
}

async fn handle_object(
    state: &AppState,
    method: Method,
    bucket: &str,
    key: &str,
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response, S3Error> {
    let resource = format!("/{bucket}/{key}");
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let user_meta = extract_user_metadata(headers);
    let write_cond = extract_write_condition(headers);

    match method {
        // CreateMultipartUpload: POST /{bucket}/{key}?uploads
        Method::POST if query.contains_key("uploads") => {
            let upload_id = state
                .store
                .create_multipart_upload(bucket, key, content_type, user_meta)
                .await?;
            let xml = render_initiate_multipart(bucket, key, &upload_id);
            Ok(xml_response(StatusCode::OK, xml))
        }
        // CompleteMultipartUpload: POST /{bucket}/{key}?uploadId=...
        Method::POST if query.contains_key("uploadId") => {
            let upload_id = query.get("uploadId").map(String::as_str).unwrap_or("");
            let req_parts = parse_complete_multipart_xml(&body, &resource)?;
            let meta = state
                .store
                .complete_multipart_upload(bucket, key, upload_id, &req_parts, write_cond)
                .await?;
            let xml = render_complete_multipart(&resource, bucket, key, &meta.etag);
            let mut resp = xml_response(StatusCode::OK, xml);
            if let Ok(etag_v) = HeaderValue::from_str(&meta.etag) {
                resp.headers_mut().insert(header::ETAG, etag_v);
            }
            Ok(resp)
        }
        // UploadPart: PUT /{bucket}/{key}?partNumber=n&uploadId=...
        Method::PUT if query.contains_key("uploadId") && query.contains_key("partNumber") => {
            let upload_id = query.get("uploadId").map(String::as_str).unwrap_or("");
            let part_num: u32 = query
                .get("partNumber")
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    S3Error::invalid_part("Invalid partNumber query param", &resource)
                })?;
            let etag = state
                .store
                .upload_part(bucket, key, upload_id, part_num, body.to_vec())
                .await?;
            let mut resp = StatusCode::OK.into_response();
            if let Ok(v) = HeaderValue::from_str(&etag) {
                resp.headers_mut().insert(header::ETAG, v);
            }
            Ok(resp)
        }
        // CopyObject: PUT /{bucket}/{key} with x-amz-copy-source
        Method::PUT if headers.contains_key("x-amz-copy-source") => {
            let raw_src = headers
                .get("x-amz-copy-source")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let decoded_src = decode_path(raw_src.trim_start_matches('/'));
            let (src_bucket, src_key) = decoded_src.split_once('/').ok_or_else(|| {
                S3Error::new(
                    StatusCode::BAD_REQUEST,
                    "InvalidArgument",
                    "Invalid x-amz-copy-source header",
                    &resource,
                )
            })?;
            let meta = state
                .store
                .copy_object(src_bucket, src_key, bucket, key, write_cond)
                .await?;
            let xml = render_copy_object_result(&meta.etag, meta.last_modified);
            Ok(xml_response(StatusCode::OK, xml))
        }
        // PutObject: PUT /{bucket}/{key}
        Method::PUT => {
            let meta = state
                .store
                .put_object(
                    bucket,
                    key,
                    body.to_vec(),
                    content_type,
                    user_meta,
                    write_cond,
                )
                .await?;
            let mut resp = StatusCode::OK.into_response();
            if let Ok(v) = HeaderValue::from_str(&meta.etag) {
                resp.headers_mut().insert(header::ETAG, v);
            }
            Ok(resp)
        }
        // ListParts: GET /{bucket}/{key}?uploadId=...
        Method::GET if query.contains_key("uploadId") => {
            let upload_id = query.get("uploadId").map(String::as_str).unwrap_or("");
            let parts = state.store.list_parts(bucket, key, upload_id).await?;
            let xml = render_list_parts(bucket, key, upload_id, &parts);
            Ok(xml_response(StatusCode::OK, xml))
        }
        // GetObject: GET /{bucket}/{key}
        Method::GET => {
            let obj = state.store.get_object(bucket, key).await?;
            check_read_conditions(&obj.meta, headers, &resource)?;

            if let Some(range_hdr) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                let (start, end) = parse_byte_range(range_hdr, obj.body.len(), &resource)?;
                let slice = obj.body[start..=end].to_vec();
                let mut resp = (StatusCode::PARTIAL_CONTENT, slice).into_response();
                apply_object_headers(&mut resp, &obj.meta, (end - start + 1) as u64);
                let cr = format!("bytes {start}-{end}/{}", obj.body.len());
                if let Ok(v) = HeaderValue::from_str(&cr) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                Ok(resp)
            } else {
                let size = obj.meta.size;
                let mut resp = (StatusCode::OK, obj.body).into_response();
                apply_object_headers(&mut resp, &obj.meta, size);
                Ok(resp)
            }
        }
        // HeadObject: HEAD /{bucket}/{key}
        Method::HEAD => {
            let meta = state.store.head_object(bucket, key).await?;
            check_read_conditions(&meta, headers, &resource)?;
            let mut resp = StatusCode::OK.into_response();
            apply_object_headers(&mut resp, &meta, meta.size);
            Ok(resp)
        }
        // AbortMultipartUpload: DELETE /{bucket}/{key}?uploadId=...
        Method::DELETE if query.contains_key("uploadId") => {
            let upload_id = query.get("uploadId").map(String::as_str).unwrap_or("");
            state
                .store
                .abort_multipart_upload(bucket, key, upload_id)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        // DeleteObject: DELETE /{bucket}/{key}
        Method::DELETE => {
            state.store.delete_object(bucket, key).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(S3Error::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "Method not allowed on object resource.",
            resource,
        )),
    }
}

fn xml_response(status: StatusCode, xml: String) -> Response {
    let mut resp = (status, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml"),
    );
    resp
}

fn extract_user_metadata(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    for (k, v) in headers {
        if let Some(suffix) = k.as_str().strip_prefix("x-amz-meta-")
            && let Ok(val) = v.to_str()
        {
            meta.insert(suffix.to_string(), val.to_string());
        }
    }
    meta
}

fn extract_write_condition(headers: &HeaderMap) -> WriteCondition {
    if let Some(v) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && v.trim() == "*"
    {
        return WriteCondition::IfNoneMatchStar;
    }
    if let Some(v) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        return WriteCondition::IfMatch(v.trim().to_string());
    }
    WriteCondition::None
}

fn check_read_conditions(
    meta: &ObjectMeta,
    headers: &HeaderMap,
    resource: &str,
) -> Result<(), S3Error> {
    if let Some(if_match) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok())
        && normalize_etag(if_match) != normalize_etag(&meta.etag)
    {
        return Err(S3Error::precondition_failed(resource));
    }
    if let Some(if_none) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && (if_none.trim() == "*" || normalize_etag(if_none) == normalize_etag(&meta.etag))
    {
        return Err(S3Error::not_modified(resource));
    }
    Ok(())
}

fn parse_byte_range(
    header_val: &str,
    total_len: usize,
    resource: &str,
) -> Result<(usize, usize), S3Error> {
    if total_len == 0 {
        return Err(S3Error::invalid_range(resource));
    }
    let spec = header_val
        .trim()
        .strip_prefix("bytes=")
        .ok_or_else(|| S3Error::invalid_range(resource))?;
    let first_range = spec.split(',').next().unwrap_or("").trim();
    let (start_s, end_s) = first_range
        .split_once('-')
        .ok_or_else(|| S3Error::invalid_range(resource))?;

    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: usize = end_s
            .parse()
            .map_err(|_| S3Error::invalid_range(resource))?;
        if suffix == 0 {
            return Err(S3Error::invalid_range(resource));
        }
        let start = total_len.saturating_sub(suffix);
        return Ok((start, total_len - 1));
    }

    let start: usize = start_s
        .parse()
        .map_err(|_| S3Error::invalid_range(resource))?;
    let end: usize = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s
            .parse::<usize>()
            .map_err(|_| S3Error::invalid_range(resource))?
            .min(total_len - 1)
    };
    if start >= total_len || start > end {
        return Err(S3Error::invalid_range(resource));
    }
    Ok((start, end))
}

fn apply_object_headers(resp: &mut Response, meta: &ObjectMeta, content_len: u64) {
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&meta.etag) {
        hdrs.insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&meta.content_type) {
        hdrs.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&content_len.to_string()) {
        hdrs.insert(header::CONTENT_LENGTH, v);
    }
    let lm = httpdate::fmt_http_date(std::time::SystemTime::from(meta.last_modified));
    if let Ok(v) = HeaderValue::from_str(&lm) {
        hdrs.insert(header::LAST_MODIFIED, v);
    }
    hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    for (k, v) in &meta.metadata {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(format!("x-amz-meta-{k}").as_bytes()),
            HeaderValue::from_str(v),
        ) {
            hdrs.insert(name, val);
        }
    }
}

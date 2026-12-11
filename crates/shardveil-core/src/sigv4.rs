//! Full AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signing and verification for S3.
//!
//! Supports both Authorization-header signing and query-parameter presigned URLs,
//! RFC 3986 URI encoding, clock-skew checking, and constant-time signature verification.

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, NaiveDateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const S3_SERVICE: &str = "s3";
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
pub const MAX_CLOCK_SKEW_SECS: i64 = 15 * 60;

/// RFC 3986 unreserved characters are NOT encoded; everything else is percent-encoded (uppercase hex).
const AWS_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// URI-encode a single path segment or query key/value per AWS SigV4 spec.
pub fn aws_uri_encode(input: &str) -> String {
    utf8_percent_encode(input, AWS_ENCODE_SET).to_string()
}

/// Encode a URL path keeping `/` delimiters intact.
pub fn canonical_uri(raw_path: &str) -> String {
    if raw_path.is_empty() || raw_path == "/" {
        return "/".to_string();
    }
    let decoded_segments: Vec<String> = raw_path
        .split('/')
        .map(|seg| {
            let decoded = percent_decode_str(seg).decode_utf8_lossy();
            aws_uri_encode(&decoded)
        })
        .collect();
    let joined = decoded_segments.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

/// Canonicalize query parameters per SigV4 (sorted by encoded key then encoded value).
pub fn canonical_query_string(raw_query: &str, exclude_key: Option<&str>) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let k_dec = percent_decode_str(k).decode_utf8_lossy();
        if let Some(skip) = exclude_key
            && k_dec == skip
        {
            continue;
        }
        let v_dec = percent_decode_str(v).decode_utf8_lossy();
        pairs.push((aws_uri_encode(&k_dec), aws_uri_encode(&v_dec)));
    }
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn derive_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> [u8; 32] {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// Normalize whitespace in header values per AWS SigV4.
fn trim_all_header_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut prev_space = false;
    for ch in val.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Headers produced by signing an outgoing S3 request.
#[derive(Debug, Clone)]
pub struct SignedHeadersOutput {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
}

/// Sign an HTTP request with AWS Signature Version 4 (Authorization header mode).
#[allow(clippy::too_many_arguments)]
pub fn sign_request_v4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    host_header: &str,
    extra_headers: &[(String, String)],
    payload_sha256: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    now: DateTime<Utc>,
) -> SignedHeadersOutput {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();

    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    headers
        .entry("host".to_string())
        .or_default()
        .push(trim_all_header_value(host_header));
    headers
        .entry("x-amz-content-sha256".to_string())
        .or_default()
        .push(payload_sha256.to_string());
    headers
        .entry("x-amz-date".to_string())
        .or_default()
        .push(amz_date.clone());

    for (k, v) in extra_headers {
        let lk = k.to_ascii_lowercase();
        if lk == "authorization"
            || lk == "host"
            || lk == "x-amz-date"
            || lk == "x-amz-content-sha256"
        {
            continue;
        }
        headers
            .entry(lk)
            .or_default()
            .push(trim_all_header_value(v));
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(headers.len());
    for (k, vals) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canon_uri = canonical_uri(raw_path);
    let canon_qs = canonical_query_string(raw_query, None);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canon_uri,
        canon_qs,
        canonical_headers,
        signed_headers,
        payload_sha256
    );

    let scope = format!("{date_stamp}/{region}/{S3_SERVICE}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let signing_key = derive_signing_key(secret_key, &date_stamp, region, S3_SERVICE);
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SignedHeadersOutput {
        authorization,
        amz_date,
        content_sha256: payload_sha256.to_string(),
    }
}

/// Generate a SigV4 presigned query string (`X-Amz-Algorithm=...&X-Amz-Signature=...`).
#[allow(clippy::too_many_arguments)]
pub fn presign_query_v4(
    method: &str,
    raw_path: &str,
    extra_query: &str,
    host_header: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    expires_secs: u64,
    now: DateTime<Utc>,
) -> String {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let scope = format!("{date_stamp}/{region}/{S3_SERVICE}/aws4_request");
    let credential = format!("{access_key}/{scope}");

    let mut q_parts = Vec::new();
    if !extra_query.is_empty() {
        q_parts.push(extra_query.to_string());
    }
    q_parts.push(format!("X-Amz-Algorithm={SIGV4_ALGORITHM}"));
    q_parts.push(format!("X-Amz-Credential={}", aws_uri_encode(&credential)));
    q_parts.push(format!("X-Amz-Date={amz_date}"));
    q_parts.push(format!("X-Amz-Expires={expires_secs}"));
    q_parts.push("X-Amz-SignedHeaders=host".to_string());

    let unsigned_query = q_parts.join("&");
    let canon_qs = canonical_query_string(&unsigned_query, None);
    let canon_uri = canonical_uri(raw_path);
    let canonical_headers = format!("host:{}\n", trim_all_header_value(host_header));
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\nhost\n{}",
        method.to_ascii_uppercase(),
        canon_uri,
        canon_qs,
        canonical_headers,
        UNSIGNED_PAYLOAD
    );

    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = derive_signing_key(secret_key, &date_stamp, region, S3_SERVICE);
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    format!("{canon_qs}&X-Amz-Signature={signature}")
}

/// Parsed fields from an incoming SigV4 request (header or presigned query).
#[derive(Debug, Clone)]
pub struct ParsedSigV4 {
    pub access_key: String,
    pub date_stamp: String,
    pub region: String,
    pub service: String,
    pub amz_date: String,
    pub signed_headers: Vec<String>,
    pub signature: String,
    pub is_presigned: bool,
    pub expires_secs: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyFailure {
    MissingAuth,
    InvalidAccessKey,
    RequestTimeTooSkewed,
    SignatureMismatch,
    MalformedAuth,
    PayloadHashMismatch,
}

/// Parse incoming SigV4 credentials from Authorization header OR presigned query parameters.
pub fn parse_incoming_sigv4(
    headers: &[(String, String)],
    raw_query: &str,
) -> std::result::Result<ParsedSigV4, VerifyFailure> {
    if let Some(auth_val) = find_header(headers, "authorization") {
        let rest = auth_val
            .trim()
            .strip_prefix(SIGV4_ALGORITHM)
            .ok_or(VerifyFailure::MalformedAuth)?
            .trim();

        let mut credential = None;
        let mut signed_headers = None;
        let mut signature = None;

        for part in rest.split(',') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("Credential=") {
                credential = Some(v.trim());
            } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
                signed_headers = Some(v.trim());
            } else if let Some(v) = part.strip_prefix("Signature=") {
                signature = Some(v.trim());
            }
        }

        let (access_key, date_stamp, region, service) =
            parse_credential_scope(credential.ok_or(VerifyFailure::MalformedAuth)?)?;
        let amz_date = find_header(headers, "x-amz-date")
            .ok_or(VerifyFailure::MalformedAuth)?
            .trim()
            .to_string();
        let sh: Vec<String> = signed_headers
            .ok_or(VerifyFailure::MalformedAuth)?
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        if sh.is_empty() {
            return Err(VerifyFailure::MalformedAuth);
        }

        return Ok(ParsedSigV4 {
            access_key,
            date_stamp,
            region,
            service,
            amz_date,
            signed_headers: sh,
            signature: signature
                .ok_or(VerifyFailure::MalformedAuth)?
                .to_ascii_lowercase(),
            is_presigned: false,
            expires_secs: None,
        });
    }

    // Check presigned query params
    let mut qp: BTreeMap<String, String> = BTreeMap::new();
    for part in raw_query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            let kd = percent_decode_str(k).decode_utf8_lossy().into_owned();
            let vd = percent_decode_str(v).decode_utf8_lossy().into_owned();
            qp.insert(kd, vd);
        }
    }

    if qp.get("X-Amz-Algorithm").map(String::as_str) == Some(SIGV4_ALGORITHM) {
        let cred = qp
            .get("X-Amz-Credential")
            .ok_or(VerifyFailure::MalformedAuth)?;
        let (access_key, date_stamp, region, service) = parse_credential_scope(cred)?;
        let amz_date = qp
            .get("X-Amz-Date")
            .ok_or(VerifyFailure::MalformedAuth)?
            .clone();
        let expires: i64 = qp
            .get("X-Amz-Expires")
            .ok_or(VerifyFailure::MalformedAuth)?
            .parse()
            .map_err(|_| VerifyFailure::MalformedAuth)?;
        let sh: Vec<String> = qp
            .get("X-Amz-SignedHeaders")
            .ok_or(VerifyFailure::MalformedAuth)?
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let sig = qp
            .get("X-Amz-Signature")
            .ok_or(VerifyFailure::MalformedAuth)?
            .to_ascii_lowercase();

        return Ok(ParsedSigV4 {
            access_key,
            date_stamp,
            region,
            service,
            amz_date,
            signed_headers: sh,
            signature: sig,
            is_presigned: true,
            expires_secs: Some(expires),
        });
    }

    Err(VerifyFailure::MissingAuth)
}

/// Verify an incoming HTTP request signed with AWS SigV4 (header or presigned query).
#[allow(clippy::too_many_arguments)]
pub fn verify_request_v4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &[(String, String)],
    body_bytes: &[u8],
    parsed: &ParsedSigV4,
    secret_key: &str,
    now: DateTime<Utc>,
) -> std::result::Result<(), VerifyFailure> {
    if parsed.service != S3_SERVICE {
        return Err(VerifyFailure::SignatureMismatch);
    }

    let req_dt = parse_amz_date(&parsed.amz_date).ok_or(VerifyFailure::MalformedAuth)?;
    let diff = (now - req_dt).num_seconds();
    if parsed.is_presigned {
        let expires = parsed.expires_secs.unwrap_or(0);
        if diff < -MAX_CLOCK_SKEW_SECS || diff > expires {
            return Err(VerifyFailure::RequestTimeTooSkewed);
        }
    } else if diff.abs() > MAX_CLOCK_SKEW_SECS {
        return Err(VerifyFailure::RequestTimeTooSkewed);
    }

    // Verify payload hash when provided as hex digest
    let payload_hash = if parsed.is_presigned {
        UNSIGNED_PAYLOAD.to_string()
    } else if let Some(h) = find_header(headers, "x-amz-content-sha256") {
        let h_trim = h.trim();
        if h_trim != UNSIGNED_PAYLOAD && !h_trim.starts_with("STREAMING-") {
            let actual = sha256_hex(body_bytes);
            if !bool::from(
                actual
                    .as_bytes()
                    .ct_eq(h_trim.to_ascii_lowercase().as_bytes()),
            ) {
                return Err(VerifyFailure::PayloadHashMismatch);
            }
        }
        h_trim.to_string()
    } else {
        sha256_hex(body_bytes)
    };

    // Group incoming headers by lowercase name
    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in headers {
        header_map
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(trim_all_header_value(v));
    }

    let mut canonical_headers = String::new();
    for sh in &parsed.signed_headers {
        let vals = header_map.get(sh).ok_or(VerifyFailure::SignatureMismatch)?;
        canonical_headers.push_str(sh);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
    }

    let canon_uri = canonical_uri(raw_path);
    let canon_qs = if parsed.is_presigned {
        canonical_query_string(raw_query, Some("X-Amz-Signature"))
    } else {
        canonical_query_string(raw_query, None)
    };
    let signed_headers_str = parsed.signed_headers.join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canon_uri,
        canon_qs,
        canonical_headers,
        signed_headers_str,
        payload_hash
    );

    let scope = format!(
        "{}/{}/{}/aws4_request",
        parsed.date_stamp, parsed.region, parsed.service
    );
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{}\n{scope}\n{}",
        parsed.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );

    let signing_key = derive_signing_key(
        secret_key,
        &parsed.date_stamp,
        &parsed.region,
        &parsed.service,
    );
    let expected_sig = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    if !bool::from(expected_sig.as_bytes().ct_eq(parsed.signature.as_bytes())) {
        return Err(VerifyFailure::SignatureMismatch);
    }

    Ok(())
}

fn parse_credential_scope(
    cred: &str,
) -> std::result::Result<(String, String, String, String), VerifyFailure> {
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" {
        return Err(VerifyFailure::MalformedAuth);
    }
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
        parts[3].to_string(),
    ))
}

fn parse_amz_date(s: &str) -> Option<DateTime<Utc>> {
    let naive = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%SZ").ok()?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn validate_bucket_name(bucket: &str) -> Result<()> {
    ensure!(
        (3..=63).contains(&bucket.len()),
        "S3 bucket name must be 3..=63 characters"
    );
    ensure!(
        bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'),
        "S3 bucket name contains invalid characters"
    );
    let first = bucket.as_bytes()[0];
    let last = *bucket.as_bytes().last().context("empty bucket")?;
    ensure!(
        first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric(),
        "S3 bucket name must begin and end with a letter or digit"
    );
    if bucket.contains("..") {
        bail!("S3 bucket name cannot contain consecutive dots");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_sign_and_verify_header_and_presigned() {
        let now = Utc::now();
        let body = b"shardveil-s3-payload";
        let payload_hash = sha256_hex(body);

        let signed = sign_request_v4(
            "PUT",
            "/my-bucket/assets/chunks/a1b2/chunk-01.dat",
            "partNumber=1&uploadId=abc-123",
            "127.0.0.1:9000",
            &[("content-type".into(), "application/octet-stream".into())],
            &payload_hash,
            "AKIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            now,
        );

        let req_headers = vec![
            ("host".into(), "127.0.0.1:9000".into()),
            ("content-type".into(), "application/octet-stream".into()),
            ("x-amz-date".into(), signed.amz_date.clone()),
            ("x-amz-content-sha256".into(), signed.content_sha256.clone()),
            ("authorization".into(), signed.authorization.clone()),
        ];

        let parsed = parse_incoming_sigv4(&req_headers, "partNumber=1&uploadId=abc-123").unwrap();
        assert_eq!(parsed.access_key, "AKIAEXAMPLE");
        verify_request_v4(
            "PUT",
            "/my-bucket/assets/chunks/a1b2/chunk-01.dat",
            "partNumber=1&uploadId=abc-123",
            &req_headers,
            body,
            &parsed,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            now,
        )
        .unwrap();

        // Tampered body must be rejected
        assert_eq!(
            verify_request_v4(
                "PUT",
                "/my-bucket/assets/chunks/a1b2/chunk-01.dat",
                "partNumber=1&uploadId=abc-123",
                &req_headers,
                b"tampered",
                &parsed,
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                now,
            ),
            Err(VerifyFailure::PayloadHashMismatch)
        );

        // Presigned URL roundtrip
        let qs = presign_query_v4(
            "GET",
            "/my-bucket/.idex",
            "",
            "127.0.0.1:9000",
            "AKIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            300,
            now,
        );
        let ps_headers = vec![("host".into(), "127.0.0.1:9000".into())];
        let parsed_ps = parse_incoming_sigv4(&ps_headers, &qs).unwrap();
        assert!(parsed_ps.is_presigned);
        verify_request_v4(
            "GET",
            "/my-bucket/.idex",
            &qs,
            &ps_headers,
            b"",
            &parsed_ps,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            now,
        )
        .unwrap();
    }
}

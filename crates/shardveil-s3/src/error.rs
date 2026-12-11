//! Authentic S3 XML Error responses.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct S3Error {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub resource: String,
    pub request_id: String,
}

impl S3Error {
    pub fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            resource: resource.into(),
            request_id: Uuid::new_v4().to_string(),
        }
    }

    pub fn no_such_bucket(bucket: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NoSuchBucket",
            format!("The specified bucket '{bucket}' does not exist."),
            format!("/{bucket}"),
        )
    }

    pub fn no_such_key(bucket: &str, key: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NoSuchKey",
            "The specified key does not exist.",
            format!("/{bucket}/{key}"),
        )
    }

    pub fn bucket_already_exists(bucket: &str) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "BucketAlreadyOwnedByYou",
            format!(
                "Your previous request to create the named bucket '{bucket}' succeeded and you already own it."
            ),
            format!("/{bucket}"),
        )
    }

    pub fn bucket_not_empty(bucket: &str) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "BucketNotEmpty",
            "The bucket you tried to delete is not empty.",
            format!("/{bucket}"),
        )
    }

    pub fn invalid_bucket_name(bucket: &str, reason: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "InvalidBucketName",
            reason,
            format!("/{bucket}"),
        )
    }

    pub fn precondition_failed(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold.",
            resource,
        )
    }

    pub fn not_modified(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_MODIFIED,
            "NotModified",
            "Object has not been modified.",
            resource,
        )
    }

    pub fn invalid_range(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "InvalidRange",
            "The requested range is not satisfiable.",
            resource,
        )
    }

    pub fn access_denied(msg: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "AccessDenied", msg, resource)
    }

    pub fn invalid_access_key(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
            resource,
        )
    }

    pub fn signature_mismatch(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "SignatureDoesNotMatch",
            "The request signature we calculated does not match the signature you provided.",
            resource,
        )
    }

    pub fn request_time_too_skewed(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "RequestTimeTooSkewed",
            "The difference between the request time and the current time is too large.",
            resource,
        )
    }

    pub fn content_sha256_mismatch(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
            resource,
        )
    }

    pub fn no_such_upload(resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NoSuchUpload",
            "The specified multipart upload does not exist.",
            resource,
        )
    }

    pub fn invalid_part(msg: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidPart", msg, resource)
    }

    pub fn malformed_xml(msg: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "MalformedXML", msg, resource)
    }

    pub fn internal(msg: impl Into<String>, resource: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            msg,
            resource,
        )
    }
}

impl IntoResponse for S3Error {
    fn into_response(self) -> Response {
        if self.status == StatusCode::NOT_MODIFIED {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(v) = HeaderValue::from_str(&self.request_id) {
                resp.headers_mut().insert("x-amz-request-id", v);
            }
            return resp;
        }

        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<Error>\
<Code>{}</Code>\
<Message>{}</Message>\
<Resource>{}</Resource>\
<RequestId>{}</RequestId>\
</Error>",
            escape_xml(self.code),
            escape_xml(&self.message),
            escape_xml(&self.resource),
            escape_xml(&self.request_id)
        );

        let mut resp = (self.status, xml).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        if let Ok(v) = HeaderValue::from_str(&self.request_id) {
            resp.headers_mut().insert("x-amz-request-id", v);
        }
        resp
    }
}

pub fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

//! S3 XML Request Parsers and Response Serializers.

use crate::error::{S3Error, escape_xml};
use crate::store::{BucketSummary, MultipartUploadInfo, ObjectMeta, UploadedPartInfo};
use chrono::{DateTime, Utc};
use quick_xml::Reader;
use quick_xml::events::Event;

const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

pub fn iso8601(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

pub fn render_list_buckets(buckets: &[BucketSummary]) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListAllMyBucketsResult xmlns=\"{S3_XMLNS}\">\
<Owner><ID>shardveil</ID><DisplayName>shardveil</DisplayName></Owner>\
<Buckets>"
    );
    for b in buckets {
        xml.push_str(&format!(
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            escape_xml(&b.name),
            iso8601(b.created_at)
        ));
    }
    xml.push_str("</Buckets></ListAllMyBucketsResult>");
    xml
}

#[allow(clippy::too_many_arguments)]
pub fn render_list_objects_v2(
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
    max_keys: usize,
    continuation_token: Option<&str>,
    next_continuation_token: Option<&str>,
    is_truncated: bool,
    objects: &[ObjectMeta],
    common_prefixes: &[String],
) -> String {
    let key_count = objects.len() + common_prefixes.len();
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListBucketResult xmlns=\"{S3_XMLNS}\">\
<Name>{}</Name>\
<Prefix>{}</Prefix>\
<KeyCount>{key_count}</KeyCount>\
<MaxKeys>{max_keys}</MaxKeys>\
<IsTruncated>{is_truncated}</IsTruncated>",
        escape_xml(bucket),
        escape_xml(prefix)
    );
    if let Some(d) = delimiter {
        xml.push_str(&format!("<Delimiter>{}</Delimiter>", escape_xml(d)));
    }
    if let Some(ct) = continuation_token {
        xml.push_str(&format!(
            "<ContinuationToken>{}</ContinuationToken>",
            escape_xml(ct)
        ));
    }
    if let Some(nct) = next_continuation_token {
        xml.push_str(&format!(
            "<NextContinuationToken>{}</NextContinuationToken>",
            escape_xml(nct)
        ));
    }
    for obj in objects {
        xml.push_str(&format!(
            "<Contents>\
<Key>{}</Key>\
<LastModified>{}</LastModified>\
<ETag>{}</ETag>\
<Size>{}</Size>\
<StorageClass>STANDARD</StorageClass>\
</Contents>",
            escape_xml(&obj.key),
            iso8601(obj.last_modified),
            escape_xml(&obj.etag),
            obj.size
        ));
    }
    for cp in common_prefixes {
        xml.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            escape_xml(cp)
        ));
    }
    xml.push_str("</ListBucketResult>");
    xml
}

#[allow(clippy::too_many_arguments)]
pub fn render_list_objects_v1(
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
    marker: Option<&str>,
    next_marker: Option<&str>,
    max_keys: usize,
    is_truncated: bool,
    objects: &[ObjectMeta],
    common_prefixes: &[String],
) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListBucketResult xmlns=\"{S3_XMLNS}\">\
<Name>{}</Name>\
<Prefix>{}</Prefix>\
<Marker>{}</Marker>\
<MaxKeys>{max_keys}</MaxKeys>\
<IsTruncated>{is_truncated}</IsTruncated>",
        escape_xml(bucket),
        escape_xml(prefix),
        escape_xml(marker.unwrap_or(""))
    );
    if let Some(d) = delimiter {
        xml.push_str(&format!("<Delimiter>{}</Delimiter>", escape_xml(d)));
    }
    if let Some(nm) = next_marker {
        xml.push_str(&format!("<NextMarker>{}</NextMarker>", escape_xml(nm)));
    }
    for obj in objects {
        xml.push_str(&format!(
            "<Contents>\
<Key>{}</Key>\
<LastModified>{}</LastModified>\
<ETag>{}</ETag>\
<Size>{}</Size>\
<StorageClass>STANDARD</StorageClass>\
</Contents>",
            escape_xml(&obj.key),
            iso8601(obj.last_modified),
            escape_xml(&obj.etag),
            obj.size
        ));
    }
    for cp in common_prefixes {
        xml.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            escape_xml(cp)
        ));
    }
    xml.push_str("</ListBucketResult>");
    xml
}

pub fn render_copy_object_result(etag: &str, last_modified: DateTime<Utc>) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CopyObjectResult xmlns=\"{S3_XMLNS}\">\
<ETag>{}</ETag>\
<LastModified>{}</LastModified>\
</CopyObjectResult>",
        escape_xml(etag),
        iso8601(last_modified)
    )
}

pub fn render_initiate_multipart(bucket: &str, key: &str, upload_id: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<InitiateMultipartUploadResult xmlns=\"{S3_XMLNS}\">\
<Bucket>{}</Bucket>\
<Key>{}</Key>\
<UploadId>{}</UploadId>\
</InitiateMultipartUploadResult>",
        escape_xml(bucket),
        escape_xml(key),
        escape_xml(upload_id)
    )
}

pub fn render_complete_multipart(location: &str, bucket: &str, key: &str, etag: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CompleteMultipartUploadResult xmlns=\"{S3_XMLNS}\">\
<Location>{}</Location>\
<Bucket>{}</Bucket>\
<Key>{}</Key>\
<ETag>{}</ETag>\
</CompleteMultipartUploadResult>",
        escape_xml(location),
        escape_xml(bucket),
        escape_xml(key),
        escape_xml(etag)
    )
}

pub fn render_list_parts(
    bucket: &str,
    key: &str,
    upload_id: &str,
    parts: &[UploadedPartInfo],
) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListPartsResult xmlns=\"{S3_XMLNS}\">\
<Bucket>{}</Bucket>\
<Key>{}</Key>\
<UploadId>{}</UploadId>\
<StorageClass>STANDARD</StorageClass>\
<IsTruncated>false</IsTruncated>",
        escape_xml(bucket),
        escape_xml(key),
        escape_xml(upload_id)
    );
    for p in parts {
        xml.push_str(&format!(
            "<Part>\
<PartNumber>{}</PartNumber>\
<LastModified>{}</LastModified>\
<ETag>{}</ETag>\
<Size>{}</Size>\
</Part>",
            p.part_number,
            iso8601(p.last_modified),
            escape_xml(&p.etag),
            p.size
        ));
    }
    xml.push_str("</ListPartsResult>");
    xml
}

pub fn render_list_multipart_uploads(bucket: &str, uploads: &[MultipartUploadInfo]) -> String {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ListMultipartUploadsResult xmlns=\"{S3_XMLNS}\">\
<Bucket>{}</Bucket>\
<IsTruncated>false</IsTruncated>",
        escape_xml(bucket)
    );
    for u in uploads {
        xml.push_str(&format!(
            "<Upload>\
<Key>{}</Key>\
<UploadId>{}</UploadId>\
<StorageClass>STANDARD</StorageClass>\
<Initiated>{}</Initiated>\
</Upload>",
            escape_xml(&u.key),
            escape_xml(&u.upload_id),
            iso8601(u.initiated_at)
        ));
    }
    xml.push_str("</ListMultipartUploadsResult>");
    xml
}

pub fn render_delete_objects_result(deleted: &[String], quiet: bool) -> String {
    let mut xml =
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"{S3_XMLNS}\">");
    if !quiet {
        for key in deleted {
            xml.push_str(&format!(
                "<Deleted><Key>{}</Key></Deleted>",
                escape_xml(key)
            ));
        }
    }
    xml.push_str("</DeleteResult>");
    xml
}

/// Parse `<Delete><Quiet>...</Quiet><Object><Key>...</Key></Object>...</Delete>`.
pub fn parse_delete_objects_xml(
    body: &[u8],
    resource: &str,
) -> Result<(Vec<String>, bool), S3Error> {
    let text = std::str::from_utf8(body)
        .map_err(|_| S3Error::malformed_xml("Delete XML is not valid UTF-8", resource))?;
    let mut reader = Reader::from_str(text);
    let mut keys = Vec::new();
    let mut quiet = false;
    let mut cur_tag = String::new();
    let mut cur_val = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                cur_tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                cur_val.clear();
            }
            Ok(Event::Text(t)) => {
                if cur_tag == "Key" || cur_tag == "Quiet" {
                    let s = t
                        .unescape()
                        .map_err(|e| S3Error::malformed_xml(e.to_string(), resource))?;
                    cur_val.push_str(&s);
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Key" && !cur_val.is_empty() {
                    keys.push(cur_val.clone());
                } else if name == "Quiet" {
                    quiet = cur_val.trim().eq_ignore_ascii_case("true");
                }
                cur_tag.clear();
                cur_val.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(S3Error::malformed_xml(e.to_string(), resource)),
            _ => {}
        }
    }

    Ok((keys, quiet))
}

/// Parse `<CompleteMultipartUpload><Part><PartNumber>n</PartNumber><ETag>e</ETag></Part>...</CompleteMultipartUpload>`.
pub fn parse_complete_multipart_xml(
    body: &[u8],
    resource: &str,
) -> Result<Vec<(u32, String)>, S3Error> {
    let text = std::str::from_utf8(body).map_err(|_| {
        S3Error::malformed_xml("CompleteMultipartUpload XML is not valid UTF-8", resource)
    })?;
    let mut reader = Reader::from_str(text);
    let mut parts = Vec::new();
    let mut cur_tag = String::new();
    let mut part_num: Option<u32> = None;
    let mut etag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Part" {
                    part_num = None;
                    etag.clear();
                }
                cur_tag = name;
            }
            Ok(Event::Text(t)) => {
                let s = t
                    .unescape()
                    .map_err(|e| S3Error::malformed_xml(e.to_string(), resource))?;
                match cur_tag.as_str() {
                    "PartNumber" => {
                        part_num = Some(s.trim().parse().map_err(|_| {
                            S3Error::malformed_xml("invalid PartNumber in XML", resource)
                        })?);
                    }
                    "ETag" => etag.push_str(s.trim()),
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if name == "Part" {
                    let num = part_num.ok_or_else(|| {
                        S3Error::malformed_xml("Part missing PartNumber", resource)
                    })?;
                    parts.push((num, etag.clone()));
                }
                cur_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(S3Error::malformed_xml(e.to_string(), resource)),
            _ => {}
        }
    }

    if parts.is_empty() {
        return Err(S3Error::malformed_xml(
            "CompleteMultipartUpload requires at least one Part",
            resource,
        ));
    }
    Ok(parts)
}

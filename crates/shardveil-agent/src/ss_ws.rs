//! Standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`v2ray-plugin` / SIP003) Codec
//! & Client Configuration Exporter.
//!
//! Interoperates byte-for-byte with:
//! - ShardVeil Cloudflare Workers Entry 1C (`wss://<host>/ss`)
//! - Standard Shadowsocks + `v2ray-plugin` (Shadowrocket, Clash Meta / Mihomo, Sing-box, v2rayN, Surge)

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand_core::{OsRng, RngCore};

const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use sha1::Sha1;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

pub const SS_CIPHER: &str = "aes-256-gcm";
pub const SS_KEY_LEN: usize = 32;
pub const SS_SALT_LEN: usize = 32;
pub const SS_TAG_LEN: usize = 16;
pub const SS_NONCE_LEN: usize = 12;
pub const SS_MAX_CHUNK_LEN: usize = 0x3fff;

/// Standard OpenSSL / Shadowsocks `EVP_BytesToKey(MD5)` master key derivation (32 bytes).
pub fn evp_bytes_to_key(password: &str) -> [u8; SS_KEY_LEN] {
    let pass = password.as_bytes();
    let mut out = Vec::with_capacity(SS_KEY_LEN);
    let mut prev: Option<[u8; 16]> = None;
    while out.len() < SS_KEY_LEN {
        let mut hasher = Md5::new();
        if let Some(p) = &prev {
            hasher.update(p);
        }
        hasher.update(pass);
        let digest: [u8; 16] = hasher.finalize().into();
        out.extend_from_slice(&digest);
        prev = Some(digest);
    }
    let mut key = [0u8; SS_KEY_LEN];
    key.copy_from_slice(&out[..SS_KEY_LEN]);
    key
}

/// Standard Shadowsocks AEAD per-stream subkey derivation (`HKDF-SHA1(salt, master_key, "ss-subkey")`).
pub fn derive_ss_subkey(
    master_key: &[u8; SS_KEY_LEN],
    salt: &[u8; SS_SALT_LEN],
) -> [u8; SS_KEY_LEN] {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut subkey = [0u8; SS_KEY_LEN];
    hk.expand(b"ss-subkey", &mut subkey)
        .expect("32-byte HKDF-SHA1 output");
    subkey
}

fn increment_nonce_le(nonce: &mut [u8; SS_NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

/// Encode an RFC 1928 SOCKS5 target address header (`ATYP + ADDR + PORT`) for Shadowsocks streams.
pub fn encode_socks5_address(host: &str, port: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    ensure!(!trimmed.is_empty(), "empty target host");
    let mut out = Vec::with_capacity(4 + trimmed.len());
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = trimmed.as_bytes();
        ensure!(hb.len() <= 255, "domain name exceeds 255 bytes");
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Decode an RFC 1928 SOCKS5 target address header (`ATYP + ADDR + PORT`) from the start of a
/// decrypted Shadowsocks stream.
///
/// Returns `Ok(None)` when more bytes are required, or `Ok(Some((host, port, bytes_consumed)))`.
pub fn decode_socks5_address(buf: &[u8]) -> Result<Option<(String, u16, usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        0x01 => {
            // IPv4 (1 + 4 + 2 = 7 bytes)
            if buf.len() < 7 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((ip.to_string(), port, 7)))
        }
        0x03 => {
            // Domain name (1 + 1 + len + 2)
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = buf[1] as usize;
            ensure!(dlen > 0, "empty SOCKS5 domain target");
            let total = 2 + dlen + 2;
            if buf.len() < total {
                return Ok(None);
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen])
                .context("invalid UTF-8 SOCKS5 domain target")?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
            Ok(Some((host, port, total)))
        }
        0x04 => {
            // IPv6 (1 + 16 + 2 = 19 bytes)
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((ip.to_string(), port, 19)))
        }
        other => bail!("unsupported SOCKS5 ATYP 0x{other:02x}"),
    }
}

/// Normalize a user-supplied Shadowsocks-over-WS URL (`https://...`, `http://...`, `wss://...`,
/// `ws://...`) into a WebSocket URL, defaulting empty/root paths to `/ss`.
pub fn normalize_ss_ws_url(raw: &str) -> Result<String> {
    let mut parsed =
        Url::parse(raw.trim()).with_context(|| format!("invalid --ss-ws URL '{raw}'"))?;
    match parsed.scheme() {
        "wss" | "ws" => {}
        "https" => {
            parsed
                .set_scheme("wss")
                .map_err(|_| anyhow!("failed to convert https:// to wss://"))?;
        }
        "http" => {
            parsed
                .set_scheme("ws")
                .map_err(|_| anyhow!("failed to convert http:// to ws://"))?;
        }
        other => {
            bail!(
                "unsupported --ss-ws URL scheme '{other}'; use wss://, ws://, https://, or http://"
            );
        }
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path("/ss");
    }
    Ok(parsed.to_string())
}

/// Streaming Shadowsocks AEAD (`aes-256-gcm`) chunk encoder.
pub struct SsAeadEncoder {
    key: LessSafeKey,
    nonce: [u8; SS_NONCE_LEN],
    pending_salt: Option<[u8; SS_SALT_LEN]>,
}

impl SsAeadEncoder {
    pub fn new(master_key: &[u8; SS_KEY_LEN]) -> Self {
        let mut salt = [0u8; SS_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self::with_salt(master_key, salt)
    }

    pub fn with_salt(master_key: &[u8; SS_KEY_LEN], salt: [u8; SS_SALT_LEN]) -> Self {
        let sub = derive_ss_subkey(master_key, &salt);
        let unbound = UnboundKey::new(&AES_256_GCM, &sub).expect("valid AES-256-GCM key");
        Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; SS_NONCE_LEN],
            pending_salt: Some(salt),
        }
    }

    pub fn encode(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out =
            Vec::with_capacity(self.pending_salt.map_or(0, |_| SS_SALT_LEN) + plaintext.len() + 64);
        if let Some(salt) = self.pending_salt.take() {
            out.extend_from_slice(&salt);
        }

        let mut offset = 0;
        while offset < plaintext.len() {
            let end = (offset + SS_MAX_CHUNK_LEN).min(plaintext.len());
            let slice = &plaintext[offset..end];
            offset = end;

            let mut len_buf = (slice.len() as u16).to_be_bytes().to_vec();
            self.key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(self.nonce),
                    Aad::empty(),
                    &mut len_buf,
                )
                .map_err(|_| anyhow!("SS AEAD seal length failed"))?;
            increment_nonce_le(&mut self.nonce);
            out.extend_from_slice(&len_buf);

            let mut body_buf = slice.to_vec();
            self.key
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(self.nonce),
                    Aad::empty(),
                    &mut body_buf,
                )
                .map_err(|_| anyhow!("SS AEAD seal payload failed"))?;
            increment_nonce_le(&mut self.nonce);
            out.extend_from_slice(&body_buf);
        }
        Ok(out)
    }
}

/// Streaming Shadowsocks AEAD (`aes-256-gcm`) chunk decoder.
pub struct SsAeadDecoder {
    master_key: [u8; SS_KEY_LEN],
    key: Option<LessSafeKey>,
    nonce: [u8; SS_NONCE_LEN],
    buf: Vec<u8>,
    pending_len: Option<usize>,
}

impl SsAeadDecoder {
    pub fn new(master_key: [u8; SS_KEY_LEN]) -> Self {
        Self {
            master_key,
            key: None,
            nonce: [0u8; SS_NONCE_LEN],
            buf: Vec::new(),
            pending_len: None,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.buf.extend_from_slice(data);
        let mut chunks = Vec::new();

        loop {
            if self.key.is_none() {
                if self.buf.len() < SS_SALT_LEN {
                    break;
                }
                let mut salt = [0u8; SS_SALT_LEN];
                salt.copy_from_slice(&self.buf[..SS_SALT_LEN]);
                self.buf.drain(..SS_SALT_LEN);
                let sub = derive_ss_subkey(&self.master_key, &salt);
                let unbound = UnboundKey::new(&AES_256_GCM, &sub).expect("valid AES-256-GCM key");
                self.key = Some(LessSafeKey::new(unbound));
            }

            let key = self.key.as_ref().unwrap();

            if self.pending_len.is_none() {
                let len_frame = 2 + SS_TAG_LEN;
                if self.buf.len() < len_frame {
                    break;
                }
                let mut enc_len: Vec<u8> = self.buf.drain(..len_frame).collect();
                let plain = key
                    .open_in_place(
                        Nonce::assume_unique_for_key(self.nonce),
                        Aad::empty(),
                        &mut enc_len,
                    )
                    .map_err(|_| anyhow!("SS AEAD length authentication failed"))?;
                increment_nonce_le(&mut self.nonce);
                let raw_len = u16::from_be_bytes([plain[0], plain[1]]);
                ensure!(
                    (raw_len & 0xc000) == 0 && raw_len > 0,
                    "invalid Shadowsocks chunk length {raw_len}"
                );
                self.pending_len = Some(raw_len as usize);
            }

            let payload_len = self.pending_len.unwrap();
            let body_frame = payload_len + SS_TAG_LEN;
            if self.buf.len() < body_frame {
                break;
            }
            let mut enc_body: Vec<u8> = self.buf.drain(..body_frame).collect();
            let plain = key
                .open_in_place(
                    Nonce::assume_unique_for_key(self.nonce),
                    Aad::empty(),
                    &mut enc_body,
                )
                .map_err(|_| anyhow!("SS AEAD payload authentication failed"))?;
            increment_nonce_le(&mut self.nonce);
            chunks.push(plain.to_vec());
            self.pending_len = None;
        }

        Ok(chunks)
    }
}

/// Generated Shadowsocks + `v2ray-plugin` WebSocket configurations for iOS / macOS / Windows apps.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SsClientBundle {
    pub cipher: String,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub path: String,
    pub ss_uri: String,
    pub clash_yaml: String,
    pub singbox_json: String,
}

pub fn build_ss_client_bundle(
    ss_ws_url: &str,
    password: &str,
    tag: &str,
) -> Result<SsClientBundle> {
    let normalized = normalize_ss_ws_url(ss_ws_url)?;
    let parsed = Url::parse(&normalized)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in --ss-ws URL"))?
        .to_string();
    let tls = parsed.scheme() == "wss";
    let port = parsed.port().unwrap_or(if tls { 443 } else { 80 });
    let path = parsed.path().to_string();

    let userinfo = general_purpose::STANDARD_NO_PAD.encode(format!("{SS_CIPHER}:{password}"));
    let mut plugin_parts = vec!["v2ray-plugin".to_string()];
    if tls {
        plugin_parts.push("tls".to_string());
    }
    plugin_parts.push("mux=0".to_string());
    plugin_parts.push("mode=websocket".to_string());
    plugin_parts.push(format!("host={host}"));
    plugin_parts.push(format!("path={path}"));
    let plugin_enc = utf8_percent_encode(&plugin_parts.join(";"), URI_COMPONENT).to_string();
    let tag_enc = utf8_percent_encode(tag, URI_COMPONENT).to_string();
    let ss_uri = format!("ss://{userinfo}@{host}:{port}/?plugin={plugin_enc}#{tag_enc}");

    let clash_yaml = format!(
        "- name: \"{tag}\"\n  type: ss\n  server: {host}\n  port: {port}\n  cipher: {SS_CIPHER}\n  password: \"{password}\"\n  udp: false\n  plugin: v2ray-plugin\n  plugin-opts:\n    mode: websocket\n    tls: {tls}\n    host: {host}\n    path: \"{path}\"\n    mux: false"
    );

    let plugin_opts_sb = if tls {
        format!("tls;mux=0;mode=websocket;host={host};path={path}")
    } else {
        format!("mux=0;mode=websocket;host={host};path={path}")
    };
    let singbox_json = serde_json::to_string_pretty(&serde_json::json!({
        "type": "shadowsocks",
        "tag": tag,
        "server": host,
        "server_port": port,
        "method": SS_CIPHER,
        "password": password,
        "plugin": "v2ray-plugin",
        "plugin_opts": plugin_opts_sb
    }))?;

    Ok(SsClientBundle {
        cipher: SS_CIPHER.to_string(),
        server: host,
        port,
        tls,
        path,
        ss_uri,
        clash_yaml,
        singbox_json,
    })
}

#[allow(dead_code)]
fn _assert_ip_types_used(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_and_multi_chunk_streaming_roundtrip() {
        let mk = evp_bytes_to_key("shardveil-test-pass");
        // Verify deterministic 32-byte key
        assert_eq!(mk, evp_bytes_to_key("shardveil-test-pass"));
        assert_ne!(mk, evp_bytes_to_key("different-pass"));

        let mut enc = SsAeadEncoder::new(&mk);
        let mut dec = SsAeadDecoder::new(mk);

        // Large payload > SS_MAX_CHUNK_LEN (16383) to exercise multi-chunk nonce incrementing
        let mut payload = vec![0u8; 40_000];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 73 + 19) & 0xff) as u8;
        }
        let wire = enc.encode(&payload).unwrap();

        // Feed fragmented slices (7 bytes at a time) to prove streaming reassembly
        let mut recovered = Vec::new();
        for piece in wire.chunks(7) {
            for out in dec.feed(piece).unwrap() {
                recovered.extend_from_slice(&out);
            }
        }
        assert_eq!(recovered, payload);

        // Wrong password must fail authentication
        let mut bad_dec = SsAeadDecoder::new(evp_bytes_to_key("wrong-password"));
        assert!(bad_dec.feed(&wire).is_err());
    }

    #[test]
    fn socks5_address_encoding_and_sip003_bundle() {
        assert_eq!(
            encode_socks5_address("1.1.1.1", 443).unwrap(),
            vec![0x01, 1, 1, 1, 1, 0x01, 0xbb]
        );
        let dom = encode_socks5_address("api.github.com", 443).unwrap();
        assert_eq!(dom[0], 0x03);
        assert_eq!(dom[1], 14);
        assert_eq!(&dom[2..16], b"api.github.com");
        assert_eq!(&dom[16..18], &[0x01, 0xbb]);
        assert_eq!(
            decode_socks5_address(&dom).unwrap(),
            Some(("api.github.com".to_string(), 443, 18))
        );
        let v4 = encode_socks5_address("1.1.1.1", 443).unwrap();
        assert_eq!(
            decode_socks5_address(&v4).unwrap(),
            Some(("1.1.1.1".to_string(), 443, 7))
        );
        let v6 = encode_socks5_address("2606:4700:4700::1111", 8443).unwrap();
        assert_eq!(
            decode_socks5_address(&v6).unwrap(),
            Some(("2606:4700:4700::1111".to_string(), 8443, 19))
        );
        assert_eq!(decode_socks5_address(&dom[..5]).unwrap(), None);

        let bundle =
            build_ss_client_bundle("https://sv.example.com", "secret123", "ShardVeil").unwrap();
        assert!(bundle.ss_uri.starts_with("ss://"));
        assert!(bundle.ss_uri.contains("v2ray-plugin"));
        assert!(bundle.ss_uri.contains("sv.example.com:443"));
        assert!(bundle.clash_yaml.contains("plugin: v2ray-plugin"));
        assert!(bundle.singbox_json.contains("\"type\": \"shadowsocks\""));
    }
}

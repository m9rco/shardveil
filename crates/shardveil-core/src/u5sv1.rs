//! U5SV1: Inner Double-Layer Authenticated Encryption Envelope.
//!
//! Architecture:
//! - Layer 1 (Inner AEAD): `AES-256-GCM` over the signed & optionally DEFLATE-compressed inner frame
//!   (which hides the sender Ed25519 identity, Ed25519 signature, message type, timestamp, and padded payload).
//! - Layer 2 (Outer AEAD): `ChaCha20-Poly1305` with an independent key and nonce derived via HKDF-SHA256
//!   from ephemeral-static X25519 + static-static X25519 + optional PSK.
//!
//! Why two independent cipher families?
//! Defense-in-depth: confidentiality and integrity hold even if either AES-GCM or ChaCha20-Poly1305
//! suffers a future cryptanalytic break or side-channel weakness.

use crate::identity::{IdentityKeyPair, PublicIdentity};
use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroize;

/// 5-byte magic header for U5SV1 envelopes.
pub const U5SV1_MAGIC: [u8; 5] = *b"U5SV1";
pub const U5SV1_VERSION: u8 = 0x01;
/// Suite 0x00 = Plaintext frame (NO encryption; opt-in only for private-ACL cloud buckets).
pub const U5SV1_SUITE_PLAINTEXT_NONE: u8 = 0x00;
/// Suite 0x01 = Inner AES-256-GCM + Outer ChaCha20-Poly1305 + Ed25519 + X25519 + HKDF-SHA256.
pub const U5SV1_SUITE_AES256GCM_CHACHA20POLY1305: u8 = 0x01;
const PLAINTEXT_META_LEN: usize = 1 + 8; // kind (1B) + timestamp_ms (8B)

pub const U5SV1_HEADER_LEN: usize = 5 + 1 + 1 + 1 + 8 + 8 + 16 + 32 + 4; // 76 bytes
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_ENVELOPE_PAYLOAD: usize = 64 * 1024 * 1024; // 64 MiB

const FLAG_COMPRESSED: u8 = 0x01;
const FLAG_HAS_PSK: u8 = 0x02;
const COMPRESS_MIN_BYTES: usize = 256;

const KDF_SALT_DOMAIN: &[u8] = b"U5SV1-KDF-SALT-v1";
const KDF_INFO_DOUBLE_AEAD: &[u8] = b"U5SV1-DOUBLE-AEAD-KEYS-v1";
const SIG_DOMAIN: &[u8] = b"U5SV1-INNER-ED25519-SIG-v1";
const L1_AAD_PREFIX: &[u8] = b"U5SV1:L1:AES256GCM:";
const L2_AAD_PREFIX: &[u8] = b"U5SV1:L2:CHACHA20POLY1305:";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageKind {
    Text = 0x01,
    Binary = 0x02,
    File = 0x03,
    TunnelData = 0x10,
    TunnelControl = 0x11,
    Heartbeat = 0x20,
}

impl MessageKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::Text),
            0x02 => Ok(Self::Binary),
            0x03 => Ok(Self::File),
            0x10 => Ok(Self::TunnelData),
            0x11 => Ok(Self::TunnelControl),
            0x20 => Ok(Self::Heartbeat),
            other => bail!("unknown U5SV1 message kind: 0x{other:02x}"),
        }
    }
}

/// Plaintext payload metadata carried inside Layer 1 of U5SV1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainMessage {
    pub kind: MessageKind,
    pub epoch: u64,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub envelope_id: [u8; 16],
    pub sender_ed25519_pub: [u8; 32],
    pub body: Vec<u8>,
}

/// Parameters controlling U5SV1 encryption.
#[derive(Debug, Clone)]
pub struct SealOptions<'a> {
    pub channel_id: &'a str,
    pub epoch: u64,
    pub seq: u64,
    pub kind: MessageKind,
    pub timestamp_ms: u64,
    pub psk: Option<&'a [u8]>,
    /// Minimum random inner padding added to obscure exact plaintext lengths.
    pub min_padding: usize,
    /// Optional fixed envelope_id (random if None).
    pub envelope_id: Option<[u8; 16]>,
}

impl<'a> SealOptions<'a> {
    pub fn new(channel_id: &'a str, epoch: u64, seq: u64, kind: MessageKind) -> Self {
        let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
        Self {
            channel_id,
            epoch,
            seq,
            kind,
            timestamp_ms: now_ms,
            psk: None,
            min_padding: 32,
            envelope_id: None,
        }
    }
}

struct DerivedLayerKeys {
    k_inner: [u8; 32],
    nonce_inner: [u8; 12],
    k_outer: [u8; 32],
    nonce_outer: [u8; 12],
}

impl Drop for DerivedLayerKeys {
    fn drop(&mut self) {
        self.k_inner.zeroize();
        self.nonce_inner.zeroize();
        self.k_outer.zeroize();
        self.nonce_outer.zeroize();
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_double_aead_keys(
    eph_shared: &[u8; 32],
    static_shared: &[u8; 32],
    psk: Option<&[u8]>,
    channel_id: &str,
    epoch: u64,
    seq: u64,
    envelope_id: &[u8; 16],
    eph_pub: &[u8; 32],
) -> DerivedLayerKeys {
    let mut ikm = Vec::with_capacity(64 + psk.map_or(0, <[u8]>::len));
    ikm.extend_from_slice(eph_shared);
    ikm.extend_from_slice(static_shared);
    if let Some(p) = psk {
        ikm.extend_from_slice(p);
    }

    let mut salt_h = Sha256::new();
    salt_h.update(KDF_SALT_DOMAIN);
    salt_h.update((channel_id.len() as u32).to_be_bytes());
    salt_h.update(channel_id.as_bytes());
    salt_h.update(epoch.to_be_bytes());
    salt_h.update(seq.to_be_bytes());
    salt_h.update(envelope_id);
    salt_h.update(eph_pub);
    let salt = salt_h.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 32 + 12 + 32 + 12];
    hk.expand(KDF_INFO_DOUBLE_AEAD, &mut okm)
        .expect("88-byte HKDF output");
    ikm.zeroize();

    let mut keys = DerivedLayerKeys {
        k_inner: [0u8; 32],
        nonce_inner: [0u8; 12],
        k_outer: [0u8; 32],
        nonce_outer: [0u8; 12],
    };
    keys.k_inner.copy_from_slice(&okm[0..32]);
    keys.nonce_inner.copy_from_slice(&okm[32..44]);
    keys.k_outer.copy_from_slice(&okm[44..76]);
    keys.nonce_outer.copy_from_slice(&okm[76..88]);
    okm.zeroize();
    keys
}

fn build_l1_aad(
    channel_id: &str,
    epoch: u64,
    seq: u64,
    envelope_id: &[u8; 16],
    eph_pub: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(L1_AAD_PREFIX.len() + 4 + channel_id.len() + 8 + 8 + 16 + 32);
    aad.extend_from_slice(L1_AAD_PREFIX);
    aad.extend_from_slice(&(channel_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(channel_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(envelope_id);
    aad.extend_from_slice(eph_pub);
    aad
}

fn build_l2_aad(header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(L2_AAD_PREFIX.len() + header.len());
    aad.extend_from_slice(L2_AAD_PREFIX);
    aad.extend_from_slice(header);
    aad
}

fn build_sig_input(
    channel_id: &str,
    epoch: u64,
    seq: u64,
    envelope_id: &[u8; 16],
    eph_pub: &[u8; 32],
    inner_body_without_sig: &[u8],
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(SIG_DOMAIN);
    h.update((channel_id.len() as u32).to_be_bytes());
    h.update(channel_id.as_bytes());
    h.update(epoch.to_be_bytes());
    h.update(seq.to_be_bytes());
    h.update(envelope_id);
    h.update(eph_pub);
    h.update(inner_body_without_sig);
    h.finalize().to_vec()
}

/// Seal a plaintext payload into a double-layer authenticated `U5SV1` envelope.
pub fn seal_u5sv1(
    sender: &IdentityKeyPair,
    recipient: &PublicIdentity,
    plaintext: &[u8],
    opts: &SealOptions<'_>,
) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(
        plaintext.len() <= MAX_ENVELOPE_PAYLOAD,
        "plaintext exceeds max U5SV1 payload size ({} > {})",
        plaintext.len(),
        MAX_ENVELOPE_PAYLOAD
    );

    let envelope_id = opts.envelope_id.unwrap_or_else(|| {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        id
    });

    // Ephemeral X25519 keypair for forward secrecy per envelope.
    let eph_priv = X25519Secret::random_from_rng(OsRng);
    let eph_pub = X25519PublicKey::from(&eph_priv).to_bytes();
    let eph_shared = eph_priv
        .diffie_hellman(&X25519PublicKey::from(recipient.x25519_pub))
        .to_bytes();
    ensure!(
        !bool::from(eph_shared.ct_eq(&[0u8; 32])),
        "rejected low-order ephemeral X25519 shared secret"
    );

    let static_shared = sender.static_dh(recipient)?;
    let keys = derive_double_aead_keys(
        &eph_shared,
        &static_shared,
        opts.psk,
        opts.channel_id,
        opts.epoch,
        opts.seq,
        &envelope_id,
        &eph_pub,
    );

    // Optional transparent RFC 1951 DEFLATE compression if it shrinks payload.
    let mut inner_flags: u8 = 0;
    let payload_bytes: Vec<u8> = if plaintext.len() >= COMPRESS_MIN_BYTES {
        let mut enc = DeflateEncoder::new(Vec::with_capacity(plaintext.len()), Compression::fast());
        enc.write_all(plaintext)?;
        let compressed = enc.finish()?;
        if compressed.len() < plaintext.len() {
            inner_flags |= FLAG_COMPRESSED;
            compressed
        } else {
            plaintext.to_vec()
        }
    } else {
        plaintext.to_vec()
    };

    // Random inner padding: min_padding .. min_padding + 63 bytes (bounded to u16::MAX).
    let extra_pad = (OsRng.next_u32() as usize) % 64;
    let pad_len = (opts.min_padding + extra_pad).min(u16::MAX as usize);
    let mut padding = vec![0u8; pad_len];
    OsRng.fill_bytes(&mut padding);

    // Build inner frame (without trailing 64-byte signature yet).
    let sender_pub = sender.public();
    let mut inner_frame =
        Vec::with_capacity(1 + 1 + 8 + 8 + 32 + 4 + payload_bytes.len() + 2 + pad_len + 64);
    inner_frame.push(opts.kind as u8);
    inner_frame.push(inner_flags);
    inner_frame.extend_from_slice(&opts.timestamp_ms.to_be_bytes());
    inner_frame.extend_from_slice(&opts.seq.to_be_bytes());
    inner_frame.extend_from_slice(&sender_pub.ed25519_pub);
    inner_frame.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
    inner_frame.extend_from_slice(&payload_bytes);
    inner_frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
    inner_frame.extend_from_slice(&padding);

    let sig_digest = build_sig_input(
        opts.channel_id,
        opts.epoch,
        opts.seq,
        &envelope_id,
        &eph_pub,
        &inner_frame,
    );
    let sig = sender.sign(&sig_digest);
    inner_frame.extend_from_slice(&sig);

    // Layer 1 AEAD: AES-256-GCM
    let l1_aad = build_l1_aad(
        opts.channel_id,
        opts.epoch,
        opts.seq,
        &envelope_id,
        &eph_pub,
    );
    let l1_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &keys.k_inner)
            .map_err(|_| anyhow!("AES-256-GCM key init"))?,
    );
    let mut l1_buf = inner_frame;
    l1_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(keys.nonce_inner),
            Aad::from(&l1_aad),
            &mut l1_buf,
        )
        .map_err(|_| anyhow!("U5SV1 Layer 1 AES-256-GCM seal failed"))?;

    // Outer Header (76 bytes)
    let outer_flags = if opts.psk.is_some() { FLAG_HAS_PSK } else { 0 };
    let outer_ct_len = (l1_buf.len() + AEAD_TAG_LEN) as u32;
    let mut header = Vec::with_capacity(U5SV1_HEADER_LEN);
    header.extend_from_slice(&U5SV1_MAGIC);
    header.push(U5SV1_VERSION);
    header.push(outer_flags);
    header.push(U5SV1_SUITE_AES256GCM_CHACHA20POLY1305);
    header.extend_from_slice(&opts.epoch.to_be_bytes());
    header.extend_from_slice(&opts.seq.to_be_bytes());
    header.extend_from_slice(&envelope_id);
    header.extend_from_slice(&eph_pub);
    header.extend_from_slice(&outer_ct_len.to_be_bytes());
    debug_assert_eq!(header.len(), U5SV1_HEADER_LEN);

    // Layer 2 AEAD: ChaCha20-Poly1305
    let l2_aad = build_l2_aad(&header);
    let l2_key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &keys.k_outer)
            .map_err(|_| anyhow!("ChaCha20-Poly1305 key init"))?,
    );
    let mut l2_buf = l1_buf;
    l2_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(keys.nonce_outer),
            Aad::from(&l2_aad),
            &mut l2_buf,
        )
        .map_err(|_| anyhow!("U5SV1 Layer 2 ChaCha20-Poly1305 seal failed"))?;

    let mut out = Vec::with_capacity(header.len() + l2_buf.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&l2_buf);
    Ok((out, envelope_id))
}

/// Unwrap and authenticate a double-layer `U5SV1` envelope.
pub fn open_u5sv1(
    recipient: &IdentityKeyPair,
    expected_sender: &PublicIdentity,
    channel_id: &str,
    psk: Option<&[u8]>,
    envelope: &[u8],
) -> Result<PlainMessage> {
    ensure!(
        envelope.len() >= U5SV1_HEADER_LEN + 2 * AEAD_TAG_LEN,
        "U5SV1 envelope truncated ({} bytes)",
        envelope.len()
    );

    let header = &envelope[..U5SV1_HEADER_LEN];
    ensure!(
        bool::from(header[0..5].ct_eq(&U5SV1_MAGIC)),
        "invalid U5SV1 magic header"
    );
    let version = header[5];
    ensure!(
        version == U5SV1_VERSION,
        "unsupported U5SV1 version: {version}"
    );
    let outer_flags = header[6];
    let suite = header[7];
    ensure!(
        suite == U5SV1_SUITE_AES256GCM_CHACHA20POLY1305,
        "unsupported U5SV1 cipher suite: 0x{suite:02x}"
    );

    let has_psk_flag = (outer_flags & FLAG_HAS_PSK) != 0;
    ensure!(
        has_psk_flag == psk.is_some(),
        "U5SV1 PSK requirement mismatch (envelope has_psk={has_psk_flag})"
    );

    let epoch = u64::from_be_bytes(header[8..16].try_into()?);
    let seq = u64::from_be_bytes(header[16..24].try_into()?);
    let mut envelope_id = [0u8; 16];
    envelope_id.copy_from_slice(&header[24..40]);
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&header[40..72]);
    let outer_ct_len = u32::from_be_bytes(header[72..76].try_into()?) as usize;

    let outer_ct = &envelope[U5SV1_HEADER_LEN..];
    ensure!(
        outer_ct.len() == outer_ct_len,
        "U5SV1 outer ciphertext length mismatch (header={outer_ct_len}, actual={})",
        outer_ct.len()
    );

    let eph_shared = recipient
        .x25519_secret()
        .diffie_hellman(&X25519PublicKey::from(eph_pub))
        .to_bytes();
    ensure!(
        !bool::from(eph_shared.ct_eq(&[0u8; 32])),
        "rejected low-order ephemeral X25519 shared secret"
    );
    let static_shared = recipient.static_dh(expected_sender)?;

    let keys = derive_double_aead_keys(
        &eph_shared,
        &static_shared,
        psk,
        channel_id,
        epoch,
        seq,
        &envelope_id,
        &eph_pub,
    );

    // Layer 2 AEAD open: ChaCha20-Poly1305
    let l2_aad = build_l2_aad(header);
    let l2_key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &keys.k_outer)
            .map_err(|_| anyhow!("ChaCha20-Poly1305 key init"))?,
    );
    let mut l2_buf = outer_ct.to_vec();
    let l1_ct_len = l2_key
        .open_in_place(
            Nonce::assume_unique_for_key(keys.nonce_outer),
            Aad::from(&l2_aad),
            &mut l2_buf,
        )
        .map_err(|_| anyhow!("U5SV1 Layer 2 ChaCha20-Poly1305 authentication failed"))?
        .len();
    l2_buf.truncate(l1_ct_len);

    // Layer 1 AEAD open: AES-256-GCM
    let l1_aad = build_l1_aad(channel_id, epoch, seq, &envelope_id, &eph_pub);
    let l1_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &keys.k_inner)
            .map_err(|_| anyhow!("AES-256-GCM key init"))?,
    );
    let inner_len = l1_key
        .open_in_place(
            Nonce::assume_unique_for_key(keys.nonce_inner),
            Aad::from(&l1_aad),
            &mut l2_buf,
        )
        .map_err(|_| anyhow!("U5SV1 Layer 1 AES-256-GCM authentication failed"))?
        .len();
    l2_buf.truncate(inner_len);

    // Parse inner frame: 1+1+8+8+32+4 + payload + 2 + pad + 64
    let min_inner = 1 + 1 + 8 + 8 + 32 + 4 + 2 + 64;
    ensure!(l2_buf.len() >= min_inner, "U5SV1 inner frame truncated");

    let sig_offset = l2_buf.len() - 64;
    let inner_body = &l2_buf[..sig_offset];
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&l2_buf[sig_offset..]);

    let kind = MessageKind::from_u8(inner_body[0])?;
    let inner_flags = inner_body[1];
    let timestamp_ms = u64::from_be_bytes(inner_body[2..10].try_into()?);
    let inner_seq = u64::from_be_bytes(inner_body[10..18].try_into()?);
    ensure!(inner_seq == seq, "U5SV1 inner/outer seq mismatch");

    let mut sender_ed25519_pub = [0u8; 32];
    sender_ed25519_pub.copy_from_slice(&inner_body[18..50]);
    ensure!(
        bool::from(sender_ed25519_pub.ct_eq(&expected_sender.ed25519_pub)),
        "U5SV1 inner sender identity does not match pinned peer"
    );

    // Verify inner Ed25519 signature before trusting payload bytes.
    let sig_digest = build_sig_input(channel_id, epoch, seq, &envelope_id, &eph_pub, inner_body);
    expected_sender.verify_signature(&sig_digest, &sig_bytes)?;

    let payload_len = u32::from_be_bytes(inner_body[50..54].try_into()?) as usize;
    let payload_end = 54usize
        .checked_add(payload_len)
        .context("payload length overflow")?;
    ensure!(
        payload_end + 2 <= inner_body.len(),
        "U5SV1 inner payload bounds invalid"
    );
    let raw_payload = &inner_body[54..payload_end];
    let pad_len = u16::from_be_bytes(inner_body[payload_end..payload_end + 2].try_into()?) as usize;
    ensure!(
        payload_end + 2 + pad_len == inner_body.len(),
        "U5SV1 padding length mismatch"
    );

    let body = if (inner_flags & FLAG_COMPRESSED) != 0 {
        let dec = DeflateDecoder::new(raw_payload);
        let mut out = Vec::new();
        dec.take((MAX_ENVELOPE_PAYLOAD + 1) as u64)
            .read_to_end(&mut out)
            .context("U5SV1 DEFLATE decompression failed")?;
        ensure!(
            out.len() <= MAX_ENVELOPE_PAYLOAD,
            "decompressed payload exceeds max U5SV1 limit"
        );
        out
    } else {
        raw_payload.to_vec()
    };

    Ok(PlainMessage {
        kind,
        epoch,
        seq,
        timestamp_ms,
        envelope_id,
        sender_ed25519_pub,
        body,
    })
}

/// Frame a plaintext payload WITHOUT application-layer encryption (`suite = 0x00`).
///
/// Intended strictly for private-ACL cloud S3 buckets already protected by TLS + SigV4 IAM,
/// eliminating AEAD, X25519, and Ed25519 CPU overhead while retaining framing, optional DEFLATE
/// compression, and sender identity binding.
pub fn seal_plaintext_u5sv1(
    sender: &IdentityKeyPair,
    plaintext: &[u8],
    opts: &SealOptions<'_>,
) -> Result<(Vec<u8>, [u8; 16])> {
    ensure!(
        plaintext.len() <= MAX_ENVELOPE_PAYLOAD,
        "plaintext exceeds max U5SV1 payload size ({} > {})",
        plaintext.len(),
        MAX_ENVELOPE_PAYLOAD
    );

    let envelope_id = opts.envelope_id.unwrap_or_else(|| {
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        id
    });

    let mut outer_flags: u8 = 0;
    let payload_bytes: Vec<u8> = if plaintext.len() >= COMPRESS_MIN_BYTES {
        let mut enc = DeflateEncoder::new(Vec::with_capacity(plaintext.len()), Compression::fast());
        enc.write_all(plaintext)?;
        let compressed = enc.finish()?;
        if compressed.len() < plaintext.len() {
            outer_flags |= FLAG_COMPRESSED;
            compressed
        } else {
            plaintext.to_vec()
        }
    } else {
        plaintext.to_vec()
    };

    let sender_pub = sender.public();
    let frame_len = (PLAINTEXT_META_LEN + payload_bytes.len()) as u32;
    let mut out = Vec::with_capacity(U5SV1_HEADER_LEN + PLAINTEXT_META_LEN + payload_bytes.len());
    out.extend_from_slice(&U5SV1_MAGIC);
    out.push(U5SV1_VERSION);
    out.push(outer_flags);
    out.push(U5SV1_SUITE_PLAINTEXT_NONE);
    out.extend_from_slice(&opts.epoch.to_be_bytes());
    out.extend_from_slice(&opts.seq.to_be_bytes());
    out.extend_from_slice(&envelope_id);
    out.extend_from_slice(&sender_pub.ed25519_pub);
    out.extend_from_slice(&frame_len.to_be_bytes());
    debug_assert_eq!(out.len(), U5SV1_HEADER_LEN);
    out.push(opts.kind as u8);
    out.extend_from_slice(&opts.timestamp_ms.to_be_bytes());
    out.extend_from_slice(&payload_bytes);
    Ok((out, envelope_id))
}

/// Open an unencrypted `U5SV1` plaintext frame (`suite = 0x00`).
///
/// Only invoked when the local channel explicitly opts into `EncryptionMode::None`.
pub fn open_plaintext_u5sv1(
    expected_sender: &PublicIdentity,
    envelope: &[u8],
) -> Result<PlainMessage> {
    ensure!(
        envelope.len() >= U5SV1_HEADER_LEN + PLAINTEXT_META_LEN,
        "U5SV1 plaintext frame truncated ({} bytes)",
        envelope.len()
    );
    let header = &envelope[..U5SV1_HEADER_LEN];
    ensure!(
        bool::from(header[0..5].ct_eq(&U5SV1_MAGIC)),
        "invalid U5SV1 magic header"
    );
    let version = header[5];
    ensure!(
        version == U5SV1_VERSION,
        "unsupported U5SV1 version: {version}"
    );
    let outer_flags = header[6];
    let suite = header[7];
    ensure!(
        suite == U5SV1_SUITE_PLAINTEXT_NONE,
        "expected plaintext U5SV1 suite 0x00, got 0x{suite:02x}"
    );

    let epoch = u64::from_be_bytes(header[8..16].try_into()?);
    let seq = u64::from_be_bytes(header[16..24].try_into()?);
    let mut envelope_id = [0u8; 16];
    envelope_id.copy_from_slice(&header[24..40]);
    let mut sender_ed25519_pub = [0u8; 32];
    sender_ed25519_pub.copy_from_slice(&header[40..72]);
    ensure!(
        bool::from(sender_ed25519_pub.ct_eq(&expected_sender.ed25519_pub)),
        "U5SV1 plaintext sender identity does not match pinned peer"
    );
    let frame_len = u32::from_be_bytes(header[72..76].try_into()?) as usize;

    let frame = &envelope[U5SV1_HEADER_LEN..];
    ensure!(
        frame.len() == frame_len && frame.len() >= PLAINTEXT_META_LEN,
        "U5SV1 plaintext frame length mismatch (header={frame_len}, actual={})",
        frame.len()
    );

    let kind = MessageKind::from_u8(frame[0])?;
    let timestamp_ms = u64::from_be_bytes(frame[1..9].try_into()?);
    let raw_payload = &frame[9..];

    let body = if (outer_flags & FLAG_COMPRESSED) != 0 {
        let dec = DeflateDecoder::new(raw_payload);
        let mut out = Vec::new();
        dec.take((MAX_ENVELOPE_PAYLOAD + 1) as u64)
            .read_to_end(&mut out)
            .context("U5SV1 plaintext DEFLATE decompression failed")?;
        ensure!(
            out.len() <= MAX_ENVELOPE_PAYLOAD,
            "decompressed payload exceeds max U5SV1 limit"
        );
        out
    } else {
        raw_payload.to_vec()
    };

    Ok(PlainMessage {
        kind,
        epoch,
        seq,
        timestamp_ms,
        envelope_id,
        sender_ed25519_pub,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u5sv1_double_aead_roundtrip_compressed_and_uncompressed() {
        let alice = IdentityKeyPair::from_master_seed([0x01; 32]);
        let bob = IdentityKeyPair::from_master_seed([0x02; 32]);

        // Small message (uncompressed)
        let mut opts = SealOptions::new("chan-1", 1, 1, MessageKind::Text);
        opts.psk = Some(b"hybrid-psk");
        let (env, id) = seal_u5sv1(&alice, &bob.public(), b"hello shardveil", &opts).unwrap();
        let opened =
            open_u5sv1(&bob, &alice.public(), "chan-1", Some(b"hybrid-psk"), &env).unwrap();
        assert_eq!(opened.body, b"hello shardveil");
        assert_eq!(opened.envelope_id, id);
        assert_eq!(opened.epoch, 1);

        // Large repetitive message (DEFLATE compressed)
        let big = vec![b'A'; 16_384];
        let opts2 = SealOptions::new("chan-1", 2, 2, MessageKind::File);
        let (env2, _) = seal_u5sv1(&alice, &bob.public(), &big, &opts2).unwrap();
        assert!(
            env2.len() < 1024,
            "expected DEFLATE compression to shrink repetitive payload"
        );
        let opened2 = open_u5sv1(&bob, &alice.public(), "chan-1", None, &env2).unwrap();
        assert_eq!(opened2.body, big);
    }

    #[test]
    fn u5sv1_rejects_tampering_wrong_peer_and_wrong_psk() {
        let alice = IdentityKeyPair::from_master_seed([0x03; 32]);
        let bob = IdentityKeyPair::from_master_seed([0x04; 32]);
        let mallory = IdentityKeyPair::from_master_seed([0x05; 32]);

        let mut opts = SealOptions::new("secret", 7, 9, MessageKind::Text);
        opts.psk = Some(b"psk-alpha");
        let (env, _) = seal_u5sv1(&alice, &bob.public(), b"top secret", &opts).unwrap();

        // Tamper outer header
        let mut bad_hdr = env.clone();
        bad_hdr[10] ^= 0x01;
        assert!(
            open_u5sv1(
                &bob,
                &alice.public(),
                "secret",
                Some(b"psk-alpha"),
                &bad_hdr
            )
            .is_err()
        );

        // Tamper ciphertext byte
        let mut bad_ct = env.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x80;
        assert!(open_u5sv1(&bob, &alice.public(), "secret", Some(b"psk-alpha"), &bad_ct).is_err());

        // Wrong recipient
        assert!(
            open_u5sv1(
                &mallory,
                &alice.public(),
                "secret",
                Some(b"psk-alpha"),
                &env
            )
            .is_err()
        );

        // Wrong PSK
        assert!(open_u5sv1(&bob, &alice.public(), "secret", Some(b"psk-beta"), &env).is_err());

        // Wrong channel AAD
        assert!(open_u5sv1(&bob, &alice.public(), "other", Some(b"psk-alpha"), &env).is_err());
    }

    #[test]
    fn u5sv1_plaintext_roundtrip_and_strict_downgrade_rejection() {
        let alice = IdentityKeyPair::from_master_seed([0x06; 32]);
        let bob = IdentityKeyPair::from_master_seed([0x07; 32]);

        let opts = SealOptions::new("priv-bucket", 3, 3, MessageKind::Text);
        let (plain_env, id) =
            seal_plaintext_u5sv1(&alice, b"hello private cos bucket", &opts).unwrap();
        // Plaintext payload bytes are directly present in unencrypted frame
        assert!(
            plain_env
                .windows(b"hello private cos bucket".len())
                .any(|w| w == b"hello private cos bucket")
        );
        let opened = open_plaintext_u5sv1(&alice.public(), &plain_env).unwrap();
        assert_eq!(opened.body, b"hello private cos bucket");
        assert_eq!(opened.envelope_id, id);
        assert_eq!(opened.epoch, 3);

        // CRITICAL: encrypted open_u5sv1 MUST reject plaintext suite 0x00 (anti-downgrade!)
        assert!(open_u5sv1(&bob, &alice.public(), "priv-bucket", None, &plain_env).is_err());
    }
}

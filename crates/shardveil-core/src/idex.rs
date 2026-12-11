//! Five-Magic-Header Atomic Pointer (`.idex`) with Smooth Compatibility & Anti-Rollback Chain.
//!
//! `.idex` is the single atomic pointer object written via S3 conditional CAS (`If-Match` / `If-None-Match`)
//! ONLY AFTER all `N - 1` shard objects have durably landed in S3.
//!
//! ## Five 5-Byte Magic Headers (`IdexMagic`)
//! All five magic headers are exactly 5 bytes and transparently accepted by every ShardVeil reader
//! for zero-downtime smooth migration, backward compatibility, and format stealth:
//!
//! | Magic | Bytes | Profile & Compatibility Role |
//! | --- | --- | --- |
//! | `U5SV1` | `55 35 53 56 31` | Canonical v1 native atomic pointer (single latest epoch + rollback hash) |
//! | `IDEX1` | `49 44 45 58 31` | Legacy compact v1 compatible pointer (minimal footprint, default 8+4 layout) |
//! | `IDX5A` | `49 44 58 35 41` | Stealth telemetry-disguised pointer (includes benign padded cover prefix in AAD) |
//! | `SV5MP` | `53 56 35 4D 50` | Multi-pointer sliding-window ring (current commit + up to 8 recent epochs for rapid catch-up) |
//! | `U5S2C` | `55 35 53 32 43` | Forward-compatible extensible TLV pointer (supports unknown non-critical TLVs smoothly) |

use crate::mode::EncryptionMode;
use crate::shard::ShardGeometry;
use anyhow::{Context, Result, anyhow, bail, ensure};
use rand_core::{OsRng, RngCore};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const IDEX_OBJECT_SUFFIX: &str = ".idex";
pub const IDEX_MAGIC_LEN: usize = 5;
pub const IDEX_RING_WINDOW_MAX: usize = 8;
/// Header flag bit indicating an unencrypted `.idex` JSON body (opt-in only for private-ACL buckets).
pub const FLAG_IDEX_PLAINTEXT: u8 = 0x04;
const IDX5A_DISGUISE_PREFIX_LEN: usize = 32;

const IDEX_KEY_DOMAIN: &str = "shardveil-idex-aead-key-v1";
const IDEX_AAD_PREFIX: &[u8] = b"SHARDVEIL-IDEX-AAD-v1:";

/// The five canonical 5-byte magic headers supported smoothly by `.idex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdexMagic {
    /// `U5SV1`: Canonical v1 native atomic pointer.
    U5sv1,
    /// `IDEX1`: Legacy compact v1 pointer for smooth backward compatibility.
    Idex1,
    /// `IDX5A`: Stealth telemetry-disguised atomic pointer with benign cover prefix.
    Idx5a,
    /// `SV5MP`: Multi-pointer ring-window atomic pointer (ideal for streams/tunnels).
    Sv5mp,
    /// `U5S2C`: Forward-compatible extensible TLV atomic pointer.
    U5s2c,
}

impl IdexMagic {
    pub const ALL: [IdexMagic; 5] = [
        IdexMagic::U5sv1,
        IdexMagic::Idex1,
        IdexMagic::Idx5a,
        IdexMagic::Sv5mp,
        IdexMagic::U5s2c,
    ];

    pub const fn as_bytes(self) -> [u8; 5] {
        match self {
            IdexMagic::U5sv1 => *b"U5SV1",
            IdexMagic::Idex1 => *b"IDEX1",
            IdexMagic::Idx5a => *b"IDX5A",
            IdexMagic::Sv5mp => *b"SV5MP",
            IdexMagic::U5s2c => *b"U5S2C",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            IdexMagic::U5sv1 => "U5SV1",
            IdexMagic::Idex1 => "IDEX1",
            IdexMagic::Idx5a => "IDX5A",
            IdexMagic::Sv5mp => "SV5MP",
            IdexMagic::U5s2c => "U5S2C",
        }
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() >= IDEX_MAGIC_LEN, ".idex header too short");
        let b: [u8; 5] = raw[..5].try_into()?;
        match &b {
            b"U5SV1" => Ok(IdexMagic::U5sv1),
            b"IDEX1" => Ok(IdexMagic::Idex1),
            b"IDX5A" => Ok(IdexMagic::Idx5a),
            b"SV5MP" => Ok(IdexMagic::Sv5mp),
            b"U5S2C" => Ok(IdexMagic::U5s2c),
            _ => bail!("unrecognized .idex 5-byte magic header: {:02x?}", b),
        }
    }

    pub fn parse_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "U5SV1" => Ok(IdexMagic::U5sv1),
            "IDEX1" => Ok(IdexMagic::Idex1),
            "IDX5A" => Ok(IdexMagic::Idx5a),
            "SV5MP" => Ok(IdexMagic::Sv5mp),
            "U5S2C" => Ok(IdexMagic::U5s2c),
            other => bail!(
                "unknown .idex magic '{other}'; expected one of U5SV1, IDEX1, IDX5A, SV5MP, U5S2C"
            ),
        }
    }

    /// Whether this magic variant supports retaining a sliding window of recent commits.
    pub const fn supports_history_ring(self) -> bool {
        matches!(self, IdexMagic::Sv5mp | IdexMagic::U5s2c)
    }

    /// Whether this magic variant carries forward-compatible TLV extensions.
    pub const fn supports_tlv_extensions(self) -> bool {
        matches!(self, IdexMagic::U5s2c)
    }
}

/// Forward-compatible TLV extension entry carried in `U5S2C` `.idex` pointers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdexExtensionTlv {
    pub tag: u16,
    /// If `true`, older readers that do not recognize `tag` MUST fail safely rather than misinterpret.
    /// If `false`, older readers skip it smoothly while keeping full AEAD coverage.
    pub critical: bool,
    pub value: Vec<u8>,
}

/// Known extension tags supported natively by v1 readers.
pub const EXT_TAG_SENDER_HINT: u16 = 0x0001;
pub const EXT_TAG_TTL_HINT_SECS: u16 = 0x0002;
pub const EXT_TAG_MIGRATION_NOTE: u16 = 0x0003;

/// Descriptor of a single committed S3 shard epoch inside `.idex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochCommit {
    pub epoch: u64,
    pub committed_at_ms: u64,
    pub envelope_id: [u8; 16],
    pub mix_salt: [u8; 16],
    pub aont_len: usize,
    pub geometry: ShardGeometry,
    pub codebook_id: [u8; 16],
    pub shard_root_hash: [u8; 32],
    /// Payload & shard encryption mode (`u5sv1` by default for backward compatibility; `none` for opt-in private buckets).
    #[serde(default)]
    pub encryption: EncryptionMode,
}

/// Authenticated logical contents of a `.idex` atomic pointer object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdexDocument {
    pub magic: IdexMagic,
    pub generation: u64,
    /// BLAKE3 hash of the immediately preceding raw `.idex` object bytes (`[0; 32]` at genesis).
    pub prev_idex_hash: [u8; 32],
    pub current: EpochCommit,
    /// Sliding ring of prior recent epochs (oldest -> newest, excluding `current`) for catch-up.
    #[serde(default)]
    pub history: Vec<EpochCommit>,
    /// Extensible TLV list (`U5S2C`).
    #[serde(default)]
    pub extensions: Vec<IdexExtensionTlv>,
}

impl IdexDocument {
    /// Build the genesis `.idex` document (epoch 1, generation 1).
    pub fn genesis(magic: IdexMagic, commit: EpochCommit) -> Self {
        Self {
            magic,
            generation: 1,
            prev_idex_hash: [0u8; 32],
            current: commit,
            history: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Advance smoothly from a previous `.idex` document (even across different magic headers!)
    /// while linking `prev_idex_hash` and preserving the sliding-window history ring.
    pub fn advance(
        prev_doc: &IdexDocument,
        prev_raw_bytes: &[u8],
        next_magic: IdexMagic,
        next_commit: EpochCommit,
        extensions: Vec<IdexExtensionTlv>,
    ) -> Result<Self> {
        ensure!(
            next_commit.epoch > prev_doc.current.epoch,
            "next epoch ({}) must be strictly greater than previous ({})",
            next_commit.epoch,
            prev_doc.current.epoch
        );

        let prev_idex_hash = *blake3::hash(prev_raw_bytes).as_bytes();
        let mut history = if next_magic.supports_history_ring() {
            let mut ring = prev_doc.history.clone();
            ring.push(prev_doc.current.clone());
            if ring.len() > IDEX_RING_WINDOW_MAX {
                let drop_n = ring.len() - IDEX_RING_WINDOW_MAX;
                ring.drain(0..drop_n);
            }
            ring
        } else {
            Vec::new()
        };

        // Ensure history epochs stay strictly ascending
        history.sort_by_key(|c| c.epoch);

        let kept_ext = if next_magic.supports_tlv_extensions() {
            extensions
        } else {
            Vec::new()
        };

        Ok(Self {
            magic: next_magic,
            generation: prev_doc.generation.saturating_add(1),
            prev_idex_hash,
            current: next_commit,
            history,
            extensions: kept_ext,
        })
    }

    /// Return all known commits strictly newer than `last_seen_epoch`, in ascending epoch order.
    pub fn commits_after(&self, last_seen_epoch: u64) -> Vec<&EpochCommit> {
        let mut out: Vec<&EpochCommit> = self
            .history
            .iter()
            .filter(|c| c.epoch > last_seen_epoch)
            .collect();
        if self.current.epoch > last_seen_epoch {
            out.push(&self.current);
        }
        out.sort_by_key(|c| c.epoch);
        out
    }

    /// Verify rollback chain continuity against an earlier observed raw `.idex` snapshot.
    pub fn verify_chain_link(&self, prev_raw_bytes: &[u8]) -> Result<()> {
        let expected = *blake3::hash(prev_raw_bytes).as_bytes();
        ensure!(
            bool::from(self.prev_idex_hash.ct_eq(&expected)),
            ".idex anti-rollback hash chain broken (possible S3 replay or rollback attack)"
        );
        Ok(())
    }
}

/// Compact wire payload for legacy `IDEX1` pointers (minimal JSON-free serialization or compact struct).
#[derive(Debug, Serialize, Deserialize)]
struct LegacyIdex1Body {
    #[serde(rename = "gen")]
    generation: u64,
    prev: [u8; 32],
    cur: EpochCommit,
}

fn derive_idex_key(channel_root_key: &[u8; 32], channel_id: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(IDEX_KEY_DOMAIN);
    h.update(channel_root_key);
    h.update((channel_id.len() as u32).to_be_bytes().as_slice());
    h.update(channel_id.as_bytes());
    *h.finalize().as_bytes()
}

/// Canonical S3 object key for a channel's `.idex` atomic pointer.
pub fn idex_object_key(namespace: &str) -> String {
    let ns = namespace.trim_matches('/');
    if ns.is_empty() {
        IDEX_OBJECT_SUFFIX.to_string()
    } else {
        format!("{ns}/{IDEX_OBJECT_SUFFIX}")
    }
}

/// Inspect the unencrypted 5-byte magic header of a raw `.idex` object (without decrypting).
pub fn peek_idex_magic(raw: &[u8]) -> Result<IdexMagic> {
    IdexMagic::from_bytes(raw)
}

/// Encode and AEAD-authenticate a `.idex` document under its configured 5-byte magic header.
pub fn encode_idex(
    doc: &IdexDocument,
    channel_root_key: &[u8; 32],
    channel_id: &str,
) -> Result<Vec<u8>> {
    encode_idex_with_encryption(doc, channel_root_key, channel_id, EncryptionMode::U5sv1)
}

/// Encode a `.idex` document with selectable [`EncryptionMode`].
///
/// - `EncryptionMode::U5sv1`: AEAD-encrypted with ChaCha20-Poly1305 (default).
/// - `EncryptionMode::None`: stores readable UTF-8 JSON right after the 24-byte 5-magic header
///   with `FLAG_IDEX_PLAINTEXT` set (strictly rejected by encrypted channels).
pub fn encode_idex_with_encryption(
    doc: &IdexDocument,
    channel_root_key: &[u8; 32],
    channel_id: &str,
    encryption: EncryptionMode,
) -> Result<Vec<u8>> {
    doc.current.geometry.validate()?;

    let magic = doc.magic;
    let format_version: u8 = match magic {
        IdexMagic::Idex1 => 0x01,
        IdexMagic::U5sv1 => 0x01,
        IdexMagic::Idx5a => 0x02,
        IdexMagic::Sv5mp => 0x03,
        IdexMagic::U5s2c => 0x04,
    };
    let mut flags: u8 = (u8::from(magic.supports_history_ring()))
        | (u8::from(magic.supports_tlv_extensions()) << 1);
    if !encryption.is_encrypted() {
        flags |= FLAG_IDEX_PLAINTEXT;
    }

    let mut nonce_bytes = [0u8; 12];
    if encryption.is_encrypted() {
        OsRng.fill_bytes(&mut nonce_bytes);
    }

    // Optional benign disguise telemetry cover prefix for IDX5A.
    let disguise_prefix: Vec<u8> = if magic == IdexMagic::Idx5a {
        let mut p = Vec::with_capacity(IDX5A_DISGUISE_PREFIX_LEN);
        p.extend_from_slice(b"{\"schema\":\"metrics.idx\",\"v\":2}  ");
        p.truncate(IDX5A_DISGUISE_PREFIX_LEN);
        p
    } else {
        Vec::new()
    };

    // Serialize inner body according to magic profile (smoothly supporting legacy compact & extensible forms).
    let plaintext = match magic {
        IdexMagic::Idex1 => {
            let legacy = LegacyIdex1Body {
                generation: doc.generation,
                prev: doc.prev_idex_hash,
                cur: doc.current.clone(),
            };
            serde_json::to_vec(&legacy).context("serialize IDEX1 body")?
        }
        IdexMagic::U5sv1 | IdexMagic::Idx5a => {
            let mut single = doc.clone();
            single.history.clear();
            single.extensions.clear();
            serde_json::to_vec(&single).context("serialize single-pointer .idex body")?
        }
        IdexMagic::Sv5mp => {
            let mut ring_doc = doc.clone();
            ring_doc.extensions.clear();
            serde_json::to_vec(&ring_doc).context("serialize SV5MP .idex body")?
        }
        IdexMagic::U5s2c => serde_json::to_vec(doc).context("serialize U5S2C .idex body")?,
    };

    let wire_body_len = if encryption.is_encrypted() {
        plaintext.len() + 16
    } else {
        plaintext.len()
    };

    let mut header = Vec::with_capacity(5 + 1 + 1 + 1 + 12 + 4 + disguise_prefix.len());
    header.extend_from_slice(&magic.as_bytes());
    header.push(format_version);
    header.push(flags);
    header.push(disguise_prefix.len() as u8);
    header.extend_from_slice(&nonce_bytes);
    header.extend_from_slice(&(wire_body_len as u32).to_be_bytes());
    header.extend_from_slice(&disguise_prefix);

    if !encryption.is_encrypted() {
        let mut out = Vec::with_capacity(header.len() + plaintext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&plaintext);
        return Ok(out);
    }

    let mut aad = Vec::with_capacity(IDEX_AAD_PREFIX.len() + channel_id.len() + header.len());
    aad.extend_from_slice(IDEX_AAD_PREFIX);
    aad.extend_from_slice(channel_id.as_bytes());
    aad.extend_from_slice(&header);

    let key_bytes = derive_idex_key(channel_root_key, channel_id);
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).map_err(|_| anyhow!("idex AEAD key"))?,
    );

    let mut ct = plaintext;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad),
        &mut ct,
    )
    .map_err(|_| anyhow!(".idex AEAD seal failed"))?;

    let mut out = Vec::with_capacity(header.len() + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Smoothly decode & authenticate ANY of the 5 `.idex` magic header formats (`U5SV1`, `IDEX1`, `IDX5A`, `SV5MP`, `U5S2C`).
///
/// Strictly rejects plaintext `.idex` pointers (anti-downgrade default).
pub fn decode_idex(
    raw: &[u8],
    channel_root_key: &[u8; 32],
    channel_id: &str,
) -> Result<IdexDocument> {
    decode_idex_with_policy(raw, channel_root_key, channel_id, false)
}

/// Decode a `.idex` pointer with explicit plaintext acceptance policy.
pub fn decode_idex_with_policy(
    raw: &[u8],
    channel_root_key: &[u8; 32],
    channel_id: &str,
    allow_plaintext: bool,
) -> Result<IdexDocument> {
    ensure!(
        raw.len() >= 24,
        ".idex object too short ({} bytes)",
        raw.len()
    );

    let magic = IdexMagic::from_bytes(raw)?;
    let _format_version = raw[5];
    let flags = raw[6];
    let is_plaintext = (flags & FLAG_IDEX_PLAINTEXT) != 0;
    let disguise_len = raw[7] as usize;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&raw[8..20]);
    let body_len = u32::from_be_bytes(raw[20..24].try_into()?) as usize;

    let header_end = 24usize
        .checked_add(disguise_len)
        .context(".idex disguise prefix overflow")?;
    ensure!(
        header_end + body_len == raw.len(),
        ".idex length mismatch (header_end={header_end}, body_len={body_len}, raw={})",
        raw.len()
    );

    let header = &raw[..header_end];
    let body = &raw[header_end..];

    let buf: Vec<u8> = if is_plaintext {
        ensure!(
            allow_plaintext,
            "refusing unencrypted .idex pointer on an encrypted channel (pass --encryption none explicitly only on private buckets)"
        );
        body.to_vec()
    } else {
        ensure!(
            body.len() >= 16,
            ".idex AEAD ciphertext truncated ({} bytes)",
            body.len()
        );
        let mut aad = Vec::with_capacity(IDEX_AAD_PREFIX.len() + channel_id.len() + header.len());
        aad.extend_from_slice(IDEX_AAD_PREFIX);
        aad.extend_from_slice(channel_id.as_bytes());
        aad.extend_from_slice(header);

        let key_bytes = derive_idex_key(channel_root_key, channel_id);
        let key = LessSafeKey::new(
            UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
                .map_err(|_| anyhow!("idex AEAD key"))?,
        );

        let mut ct_buf = body.to_vec();
        let pt_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad),
                &mut ct_buf,
            )
            .map_err(|_| {
                anyhow!(
                    ".idex AEAD authentication failed (wrong key, channel, or tampered pointer)"
                )
            })?
            .len();
        ct_buf.truncate(pt_len);
        ct_buf
    };

    let doc: IdexDocument = match magic {
        IdexMagic::Idex1 => {
            let legacy: LegacyIdex1Body =
                serde_json::from_slice(&buf).context("decode IDEX1 body")?;
            IdexDocument {
                magic: IdexMagic::Idex1,
                generation: legacy.generation,
                prev_idex_hash: legacy.prev,
                current: legacy.cur,
                history: Vec::new(),
                extensions: Vec::new(),
            }
        }
        IdexMagic::U5sv1 | IdexMagic::Idx5a | IdexMagic::Sv5mp | IdexMagic::U5s2c => {
            let mut parsed: IdexDocument =
                serde_json::from_slice(&buf).context("decode .idex JSON body")?;
            parsed.magic = magic;
            parsed
        }
    };

    // Enforce smooth forward-compatibility contract on U5S2C TLV extensions:
    // unknown non-critical TLVs are tolerated; unknown critical TLVs fail safely!
    for ext in &doc.extensions {
        let is_known = matches!(
            ext.tag,
            EXT_TAG_SENDER_HINT | EXT_TAG_TTL_HINT_SECS | EXT_TAG_MIGRATION_NOTE
        );
        if ext.critical && !is_known {
            bail!(
                "unsupported critical .idex extension TLV 0x{:04x}; please upgrade shardveil",
                ext.tag
            );
        }
    }

    doc.current.geometry.validate()?;
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_commit(epoch: u64) -> EpochCommit {
        EpochCommit {
            epoch,
            committed_at_ms: 1_700_000_000_000 + epoch * 1000,
            envelope_id: [epoch as u8; 16],
            mix_salt: [(epoch as u8).wrapping_add(7); 16],
            aont_len: 4096,
            geometry: ShardGeometry::default(),
            codebook_id: [0xCD; 16],
            shard_root_hash: [0xEE; 32],
            encryption: EncryptionMode::U5sv1,
        }
    }

    #[test]
    fn all_five_magic_headers_encode_decode_and_migrate_smoothly() {
        let root_key = [0x99u8; 32];
        let channel = "ops-main";

        // Epoch 1: start on legacy IDEX1
        let mut doc = IdexDocument::genesis(IdexMagic::Idex1, sample_commit(1));
        let mut raw = encode_idex(&doc, &root_key, channel).unwrap();
        assert_eq!(peek_idex_magic(&raw).unwrap(), IdexMagic::Idex1);
        let dec1 = decode_idex(&raw, &root_key, channel).unwrap();
        assert_eq!(dec1.current.epoch, 1);

        // Migrate smoothly through all remaining 4 magic headers: U5SV1 -> IDX5A -> SV5MP -> U5S2C
        let seq_magics = [
            IdexMagic::U5sv1,
            IdexMagic::Idx5a,
            IdexMagic::Sv5mp,
            IdexMagic::U5s2c,
        ];
        for (i, magic) in seq_magics.into_iter().enumerate() {
            let epoch = (i + 2) as u64;
            let exts = if magic == IdexMagic::U5s2c {
                vec![
                    IdexExtensionTlv {
                        tag: EXT_TAG_MIGRATION_NOTE,
                        critical: false,
                        value: b"smooth-upgrade".to_vec(),
                    },
                    // Unknown non-critical future TLV must be skipped smoothly!
                    IdexExtensionTlv {
                        tag: 0x9999,
                        critical: false,
                        value: vec![1, 2, 3],
                    },
                ]
            } else {
                vec![]
            };
            let next_doc =
                IdexDocument::advance(&doc, &raw, magic, sample_commit(epoch), exts).unwrap();
            let next_raw = encode_idex(&next_doc, &root_key, channel).unwrap();
            assert_eq!(peek_idex_magic(&next_raw).unwrap(), magic);

            let decoded = decode_idex(&next_raw, &root_key, channel).unwrap();
            decoded.verify_chain_link(&raw).unwrap();
            assert_eq!(decoded.magic, magic);
            assert_eq!(decoded.current.epoch, epoch);

            if magic == IdexMagic::U5s2c {
                // Sliding ring preserved from SV5MP -> U5S2C
                assert!(!decoded.history.is_empty());
            }
            doc = decoded;
            raw = next_raw;
        }
    }

    #[test]
    fn u5s2c_rejects_unknown_critical_tlv() {
        let root_key = [0xAA; 32];
        let mut doc = IdexDocument::genesis(IdexMagic::U5s2c, sample_commit(1));
        doc.extensions.push(IdexExtensionTlv {
            tag: 0xBEEF,
            critical: true,
            value: vec![42],
        });
        let raw = encode_idex(&doc, &root_key, "ch").unwrap();
        assert!(decode_idex(&raw, &root_key, "ch").is_err());
    }

    #[test]
    fn plaintext_idex_roundtrip_and_strict_downgrade_rejection() {
        let root_key = [0xBB; 32];
        let mut commit = sample_commit(1);
        commit.encryption = EncryptionMode::None;
        let doc = IdexDocument::genesis(IdexMagic::Sv5mp, commit);
        let raw =
            encode_idex_with_encryption(&doc, &root_key, "priv", EncryptionMode::None).unwrap();
        // Plaintext JSON is human-readable right after the 24-byte header
        let body_str = std::str::from_utf8(&raw[24..]).unwrap();
        assert!(body_str.contains("\"encryption\":\"none\""));

        // Strict encrypted reader MUST reject plaintext .idex
        assert!(decode_idex(&raw, &root_key, "priv").is_err());
        // Explicit private-bucket plaintext reader decodes cleanly
        let decoded = decode_idex_with_policy(&raw, &root_key, "priv", true).unwrap();
        assert_eq!(decoded.current.encryption, EncryptionMode::None);
        assert_eq!(decoded.current.epoch, 1);
    }
}

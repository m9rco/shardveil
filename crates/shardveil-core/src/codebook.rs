//! Hybrid Assembly Codebook (`codebook`) for ShardVeil.
//!
//! Provides two complementary layers of covert S3 obfuscation:
//! 1. **Lexical / Structural Camouflage**: Realistic S3 object keys, MIME Content-Types,
//!    and benign container envelope headers/trailers (e.g. telemetry batches, CDN chunks,
//!    media segments, cache packs) that eliminate covert-protocol fingerprints.
//! 2. **Bijective Byte-Level Mixing**: 16 verified bijective 256-byte S-box pages combined
//!    with keyed BLAKE3 XOF masks per stripe, ensuring zero byte-size expansion on payloads
//!    and uniform statistical indistinguishability across real and decoy shards.
//!
//! Ships with a rich **built-in default dictionary** (`Codebook::builtin()`) and supports
//! loading custom JSON codebooks with strict bijectivity & integrity validation.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const CODEBOOK_HEADER_LEN: usize = 24;
pub const CODEBOOK_TRAILER_LEN: usize = 8;
pub const CODEBOOK_WRAPPER_OVERHEAD: usize = CODEBOOK_HEADER_LEN + CODEBOOK_TRAILER_LEN;
pub const NUM_SBOX_PAGES: usize = 16;

const BUILTIN_SBOX_DOMAIN: &str = "shardveil-builtin-codebook-sbox-v1";
const MIX_MASK_DOMAIN: &str = "shardveil-codebook-mix-mask-v1";
const WRAPPER_TAG_DOMAIN: &str = "shardveil-codebook-wrapper-tag-v1";
const OBJECT_KEY_DOMAIN: &str = "shardveil-codebook-s3-key-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtensionEntry {
    pub ext: String,
    pub content_type: String,
}

/// Serializable definition of a ShardVeil hybrid assembly codebook.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodebookSpec {
    pub name: String,
    pub version: u32,
    pub prefixes: Vec<String>,
    pub stems: Vec<String>,
    pub extensions: Vec<ExtensionEntry>,
    /// 8-byte realistic container magic prefixes (padded to 24 bytes with deterministic metadata).
    pub container_tags: Vec<[u8; 8]>,
    /// Bijective 256-byte substitution pages (at least 4, default 16).
    pub sbox_pages: Vec<Vec<u8>>,
}

/// Validated runtime hybrid assembly codebook with precomputed inverse S-boxes and digest ID.
#[derive(Debug, Clone)]
pub struct Codebook {
    spec: CodebookSpec,
    forward_pages: Vec<[u8; 256]>,
    inverse_pages: Vec<[u8; 256]>,
    id: [u8; 16],
}

impl Codebook {
    /// Return the built-in default hybrid assembly codebook (zero external config required).
    pub fn builtin() -> Self {
        let mut sbox_pages = Vec::with_capacity(NUM_SBOX_PAGES);
        for page_idx in 0..NUM_SBOX_PAGES {
            sbox_pages.push(generate_bijective_page(BUILTIN_SBOX_DOMAIN, page_idx as u32).to_vec());
        }

        let spec = CodebookSpec {
            name: "shardveil-builtin-v1".to_string(),
            version: 1,
            prefixes: vec![
                "assets/chunks".into(),
                "telemetry/v2/batches".into(),
                "cdn/tiles".into(),
                "media/segments".into(),
                "cache/blobs".into(),
                "analytics/parts".into(),
                "static/bundles".into(),
                "runtime/packs".into(),
            ],
            stems: vec![
                "chunk".into(),
                "part".into(),
                "tile".into(),
                "seg".into(),
                "blob".into(),
                "frame".into(),
                "pack".into(),
                "block".into(),
                "batch".into(),
                "slice".into(),
                "asset".into(),
                "unit".into(),
            ],
            extensions: vec![
                ExtensionEntry {
                    ext: ".dat".into(),
                    content_type: "application/octet-stream".into(),
                },
                ExtensionEntry {
                    ext: ".bin".into(),
                    content_type: "application/octet-stream".into(),
                },
                ExtensionEntry {
                    ext: ".pack".into(),
                    content_type: "application/octet-stream".into(),
                },
                ExtensionEntry {
                    ext: ".seg".into(),
                    content_type: "application/octet-stream".into(),
                },
                ExtensionEntry {
                    ext: ".wasm".into(),
                    content_type: "application/wasm".into(),
                },
                ExtensionEntry {
                    ext: ".webp".into(),
                    content_type: "image/webp".into(),
                },
                ExtensionEntry {
                    ext: ".gz".into(),
                    content_type: "application/gzip".into(),
                },
                ExtensionEntry {
                    ext: ".parquet".into(),
                    content_type: "application/vnd.apache.parquet".into(),
                },
            ],
            container_tags: vec![
                *b"SVPK\x00\x01\x00\x00", // cache pack
                *b"TLM2\x00\x02\x01\x00", // telemetry batch v2
                *b"CDNT\x01\x00\x00\x04", // cdn tile container
                *b"MSEG\x00\x00\x01\x08", // media segment chunk
                *b"BPAK\x02\x00\x00\x00", // bundle pack
                *b"APRT\x00\x01\x02\x00", // analytics partition
                *b"CBLB\x01\x01\x00\x00", // cache blob
                *b"RPK1\x00\x04\x00\x00", // runtime pack
            ],
            sbox_pages,
        };

        Self::from_spec(spec).expect("built-in codebook is always valid")
    }

    /// Generate a fresh custom randomized codebook seeded by caller entropy or passphrase.
    pub fn from_seed(name: impl Into<String>, seed: &[u8]) -> Result<Self> {
        let mut base = Self::builtin().spec;
        base.name = name.into();
        let domain = format!(
            "shardveil-custom-codebook-{}",
            hex::encode(blake3::hash(seed).as_bytes())
        );
        base.sbox_pages.clear();
        for page_idx in 0..NUM_SBOX_PAGES {
            base.sbox_pages
                .push(generate_bijective_page(&domain, page_idx as u32).to_vec());
        }
        Self::from_spec(base)
    }

    /// Validate and construct a runtime codebook from a `CodebookSpec`.
    pub fn from_spec(spec: CodebookSpec) -> Result<Self> {
        ensure!(
            !spec.name.trim().is_empty(),
            "codebook name cannot be empty"
        );
        ensure!(
            !spec.prefixes.is_empty(),
            "codebook prefixes cannot be empty"
        );
        ensure!(!spec.stems.is_empty(), "codebook stems cannot be empty");
        ensure!(
            !spec.extensions.is_empty(),
            "codebook extensions cannot be empty"
        );
        ensure!(
            !spec.container_tags.is_empty(),
            "codebook container_tags cannot be empty"
        );
        ensure!(
            spec.sbox_pages.len() >= 4,
            "codebook must contain at least 4 bijective S-box pages"
        );

        let mut forward_pages = Vec::with_capacity(spec.sbox_pages.len());
        let mut inverse_pages = Vec::with_capacity(spec.sbox_pages.len());

        for (idx, raw_page) in spec.sbox_pages.iter().enumerate() {
            ensure!(
                raw_page.len() == 256,
                "codebook S-box page {idx} must be 256 bytes, got {}",
                raw_page.len()
            );
            let mut fwd = [0u8; 256];
            let mut inv = [0u8; 256];
            let mut seen = [false; 256];
            for (i, &b) in raw_page.iter().enumerate() {
                if seen[b as usize] {
                    bail!(
                        "codebook S-box page {idx} is not bijective: duplicate output byte 0x{b:02x}"
                    );
                }
                seen[b as usize] = true;
                fwd[i] = b;
                inv[b as usize] = i as u8;
            }
            forward_pages.push(fwd);
            inverse_pages.push(inv);
        }

        let canonical = serde_json::to_vec(&spec).context("serialize codebook spec")?;
        let digest = blake3::derive_key("shardveil-codebook-id-v1", &canonical);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);

        Ok(Self {
            spec,
            forward_pages,
            inverse_pages,
            id,
        })
    }

    pub fn from_json(json: &str) -> Result<Self> {
        let spec: CodebookSpec =
            serde_json::from_str(json).context("invalid codebook JSON format")?;
        Self::from_spec(spec)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.spec).context("serialize codebook JSON")
    }

    pub fn spec(&self) -> &CodebookSpec {
        &self.spec
    }

    pub fn name(&self) -> &str {
        &self.spec.name
    }

    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }

    /// Deterministically derive a benign-looking S3 object key and MIME Content-Type
    /// for a given `(epoch, slot_index)`.
    pub fn derive_object_key(
        &self,
        schedule_key: &[u8; 32],
        namespace: &str,
        epoch: u64,
        slot_index: u16,
    ) -> (String, String) {
        let mut hasher = blake3::Hasher::new_derive_key(OBJECT_KEY_DOMAIN);
        hasher.update(schedule_key);
        hasher.update(&self.id);
        hasher.update(namespace.as_bytes());
        hasher.update(&epoch.to_be_bytes());
        hasher.update(&slot_index.to_be_bytes());
        let h = *hasher.finalize().as_bytes();

        let prefix_idx = (u16::from_be_bytes([h[0], h[1]]) as usize) % self.spec.prefixes.len();
        let stem_idx = (u16::from_be_bytes([h[2], h[3]]) as usize) % self.spec.stems.len();
        let ext_idx = (u16::from_be_bytes([h[4], h[5]]) as usize) % self.spec.extensions.len();

        let bucket_dir = hex::encode(&h[6..8]); // 4-hex partition shard dir like "a3f0"
        let token = hex::encode(&h[8..18]); // 20-hex opaque object hash

        let prefix = &self.spec.prefixes[prefix_idx];
        let stem = &self.spec.stems[stem_idx];
        let ext = &self.spec.extensions[ext_idx];

        let ns = namespace.trim_matches('/');
        let key = if ns.is_empty() {
            format!("{prefix}/{bucket_dir}/{stem}-{token}{}", ext.ext)
        } else {
            format!("{ns}/{prefix}/{bucket_dir}/{stem}-{token}{}", ext.ext)
        };

        (key, ext.content_type.clone())
    }

    /// Apply hybrid codebook byte-mixing and container camouflage wrapping to a shard body.
    ///
    /// Output length is strictly `raw.len() + CODEBOOK_WRAPPER_OVERHEAD` (32 bytes).
    pub fn wrap_shard(
        &self,
        schedule_key: &[u8; 32],
        epoch: u64,
        slot_index: u16,
        stripe_size: usize,
        raw: &[u8],
    ) -> Vec<u8> {
        let stripe_width = stripe_size.max(16);
        let mut mask_h = blake3::Hasher::new_derive_key(MIX_MASK_DOMAIN);
        mask_h.update(schedule_key);
        mask_h.update(&self.id);
        mask_h.update(&epoch.to_be_bytes());
        mask_h.update(&slot_index.to_be_bytes());
        let mut xof = mask_h.finalize_xof();

        // Derive 24-byte disguised container header:
        // [0..8]: benign container magic from codebook
        // [8..12]: masked payload length (XORed with XOF bytes so length field looks random/benign)
        // [12..24]: deterministic container metadata bytes
        let mut hdr_xof = [0u8; 20];
        xof.fill(&mut hdr_xof);
        let tag_idx = (u16::from_be_bytes([hdr_xof[0], hdr_xof[1]]) as usize)
            % self.spec.container_tags.len();
        let mut header = [0u8; CODEBOOK_HEADER_LEN];
        header[0..8].copy_from_slice(&self.spec.container_tags[tag_idx]);
        let len_bytes = (raw.len() as u32).to_be_bytes();
        for i in 0..4 {
            header[8 + i] = len_bytes[i] ^ hdr_xof[2 + i];
        }
        header[12..24].copy_from_slice(&hdr_xof[6..18]);

        // Bijective stripe-wise substitution + XOF stream mixing
        let mut mixed = vec![0u8; raw.len()];
        let mut mask_chunk = vec![0u8; stripe_width];
        let num_pages = self.forward_pages.len();
        let page_seed = u16::from_be_bytes([hdr_xof[18], hdr_xof[19]]) as usize;

        for (stripe_idx, chunk) in raw.chunks(stripe_width).enumerate() {
            xof.fill(&mut mask_chunk[..chunk.len()]);
            let page = &self.forward_pages[(page_seed + stripe_idx) % num_pages];
            let base = stripe_idx * stripe_width;
            for j in 0..chunk.len() {
                let x = chunk[j] ^ mask_chunk[j];
                mixed[base + j] = page[x as usize];
            }
        }

        // Compute 8-byte keyed container integrity trailer (computed identically for real & decoy shards)
        let trailer = self.compute_trailer(schedule_key, epoch, slot_index, &header, &mixed);

        let mut out = Vec::with_capacity(CODEBOOK_WRAPPER_OVERHEAD + mixed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&mixed);
        out.extend_from_slice(&trailer);
        out
    }

    /// Verify container wrapper and invert bijective codebook mixing to recover the raw shard body.
    pub fn unwrap_shard(
        &self,
        schedule_key: &[u8; 32],
        epoch: u64,
        slot_index: u16,
        stripe_size: usize,
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        ensure!(
            wrapped.len() >= CODEBOOK_WRAPPER_OVERHEAD,
            "wrapped shard truncated ({} < {})",
            wrapped.len(),
            CODEBOOK_WRAPPER_OVERHEAD
        );

        let header = &wrapped[..CODEBOOK_HEADER_LEN];
        let trailer_start = wrapped.len() - CODEBOOK_TRAILER_LEN;
        let mixed = &wrapped[CODEBOOK_HEADER_LEN..trailer_start];
        let trailer = &wrapped[trailer_start..];

        let expected_trailer = self.compute_trailer(schedule_key, epoch, slot_index, header, mixed);
        ensure!(
            bool::from(trailer.ct_eq(&expected_trailer)),
            "codebook shard integrity tag mismatch at slot {slot_index}"
        );

        let stripe_width = stripe_size.max(16);
        let mut mask_h = blake3::Hasher::new_derive_key(MIX_MASK_DOMAIN);
        mask_h.update(schedule_key);
        mask_h.update(&self.id);
        mask_h.update(&epoch.to_be_bytes());
        mask_h.update(&slot_index.to_be_bytes());
        let mut xof = mask_h.finalize_xof();

        let mut hdr_xof = [0u8; 20];
        xof.fill(&mut hdr_xof);
        let tag_idx = (u16::from_be_bytes([hdr_xof[0], hdr_xof[1]]) as usize)
            % self.spec.container_tags.len();
        ensure!(
            bool::from(header[0..8].ct_eq(&self.spec.container_tags[tag_idx])),
            "codebook container header tag mismatch at slot {slot_index}"
        );

        let mut len_bytes = [0u8; 4];
        for i in 0..4 {
            len_bytes[i] = header[8 + i] ^ hdr_xof[2 + i];
        }
        let declared_len = u32::from_be_bytes(len_bytes) as usize;
        ensure!(
            declared_len == mixed.len(),
            "codebook shard declared length ({declared_len}) != actual ({})",
            mixed.len()
        );

        let mut raw = vec![0u8; mixed.len()];
        let mut mask_chunk = vec![0u8; stripe_width];
        let num_pages = self.inverse_pages.len();
        let page_seed = u16::from_be_bytes([hdr_xof[18], hdr_xof[19]]) as usize;

        for (stripe_idx, chunk) in mixed.chunks(stripe_width).enumerate() {
            xof.fill(&mut mask_chunk[..chunk.len()]);
            let inv_page = &self.inverse_pages[(page_seed + stripe_idx) % num_pages];
            let base = stripe_idx * stripe_width;
            for j in 0..chunk.len() {
                raw[base + j] = inv_page[chunk[j] as usize] ^ mask_chunk[j];
            }
        }

        Ok(raw)
    }

    fn compute_trailer(
        &self,
        schedule_key: &[u8; 32],
        epoch: u64,
        slot_index: u16,
        header: &[u8],
        mixed: &[u8],
    ) -> [u8; CODEBOOK_TRAILER_LEN] {
        let mut h = blake3::Hasher::new_derive_key(WRAPPER_TAG_DOMAIN);
        h.update(schedule_key);
        h.update(&self.id);
        h.update(&epoch.to_be_bytes());
        h.update(&slot_index.to_be_bytes());
        h.update(header);
        h.update(mixed);
        let full = *h.finalize().as_bytes();
        let mut out = [0u8; CODEBOOK_TRAILER_LEN];
        out.copy_from_slice(&full[..CODEBOOK_TRAILER_LEN]);
        out
    }
}

/// Deterministically generate a cryptographically shuffled bijective 256-byte permutation
/// using Fisher-Yates driven by BLAKE3 XOF.
fn generate_bijective_page(domain: &str, page_idx: u32) -> [u8; 256] {
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = i as u8;
    }

    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(&page_idx.to_be_bytes());
    let mut xof = hasher.finalize_xof();
    let mut rng_buf = [0u8; 512];
    xof.fill(&mut rng_buf);

    for i in (1..256).rev() {
        let rand_u16 = u16::from_be_bytes([rng_buf[i * 2], rng_buf[i * 2 + 1]]) as usize;
        let j = rand_u16 % (i + 1);
        table.swap(i, j);
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_codebook_wraps_and_unwraps_losslessly() {
        let cb = Codebook::builtin();
        let key = [0x42u8; 32];
        let payload: Vec<u8> = (0..1024).map(|i| (i & 0xff) as u8).collect();

        let wrapped = cb.wrap_shard(&key, 7, 3, 64, &payload);
        assert_eq!(wrapped.len(), payload.len() + CODEBOOK_WRAPPER_OVERHEAD);
        assert_ne!(
            &wrapped[CODEBOOK_HEADER_LEN..CODEBOOK_HEADER_LEN + 64],
            &payload[..64]
        );

        let recovered = cb.unwrap_shard(&key, 7, 3, 64, &wrapped).unwrap();
        assert_eq!(recovered, payload);

        // Wrong slot index must fail integrity check
        assert!(cb.unwrap_shard(&key, 7, 4, 64, &wrapped).is_err());

        // Single bit flip must fail integrity check
        let mut tampered = wrapped.clone();
        tampered[40] ^= 0x01;
        assert!(cb.unwrap_shard(&key, 7, 3, 64, &tampered).is_err());
    }

    #[test]
    fn custom_codebook_rejects_non_bijective_sbox() {
        let mut spec = Codebook::builtin().spec().clone();
        spec.sbox_pages[0][1] = spec.sbox_pages[0][0]; // duplicate!
        assert!(Codebook::from_spec(spec).is_err());
    }

    #[test]
    fn codebook_json_roundtrip_preserves_id() {
        let cb = Codebook::from_seed("ops-dict-2026", b"custom-seed").unwrap();
        let json = cb.to_json_pretty().unwrap();
        let loaded = Codebook::from_json(&json).unwrap();
        assert_eq!(cb.id(), loaded.id());
    }
}

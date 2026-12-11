//! Fixed `(N - 1)` S3 Shard Synthesis: Stripe Interleaving + Optional Reed-Solomon GF(2^8)
//! Erasure Redundancy + 8 Real / 4 Decoy Shards.
//!
//! Layout overview:
//! - Default Stealth Profile: `8` real data + `0` RS parity + `4` decoy = `12` (`N - 1`) S3 shards + `1` `.idex` (`N = 13`).
//! - Optional Reed-Solomon HA Profile (e.g. `8` real + `4` RS parity + `4` decoy = `16` shards, or
//!   `6` real + `2` RS parity + `4` decoy = `12` shards): systematic GF(2^8) Reed-Solomon parity shards
//!   allow lossless recovery even under heavy packet loss, corrupted shards, or full cloud-bucket outage,
//!   while preserving the strict AONT `< K` zero-leakage threshold!

use crate::codebook::Codebook;
use crate::mode::EncryptionMode;
use anyhow::{Context, Result, anyhow, ensure};
use rand_core::{OsRng, RngCore};
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

/// Default unsharded direct layout (`1` data object + `0` RS + `0` decoy + `.idex` = `N = 2`).
pub const DEFAULT_REAL_SHARDS: u16 = 1;
pub const DEFAULT_RS_PARITY_SHARDS: u16 = 0;
pub const DEFAULT_DECOY_SHARDS: u16 = 0;
pub const DEFAULT_TOTAL_OBJECTS_N: u16 =
    DEFAULT_REAL_SHARDS + DEFAULT_RS_PARITY_SHARDS + DEFAULT_DECOY_SHARDS + 1;
pub const DEFAULT_STRIPE_SIZE: usize = 16;
pub const DEFAULT_MIN_SHARD_QUANTUM: usize = 0;

/// Classic full-stealth covert sharding constants (`8` real + `4` decoy = `12` shards, `N = 13`).
pub const COVERT_REAL_SHARDS: u16 = 8;
pub const COVERT_DECOY_SHARDS: u16 = 4;

const SCHEDULE_KEY_DOMAIN: &str = "shardveil-epoch-schedule-v1";
const STRIPE_PERM_DOMAIN: &str = "shardveil-stripe-perm-v1";
const SLOT_PERM_DOMAIN: &str = "shardveil-slot-perm-v1";
const DECOY_BODY_DOMAIN: &str = "shardveil-decoy-body-v1";
const SHARD_ROOT_DOMAIN: &str = "shardveil-shard-root-v1";

/// Parameters defining the fixed `N - 1` shard geometry (`real + rs_parity + decoy = N - 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardGeometry {
    pub real_shards: u16,
    /// Optional Reed-Solomon GF(2^8) parity shards (`0` = disabled, default for backward compatibility).
    #[serde(default)]
    pub rs_parity_shards: u16,
    pub decoy_shards: u16,
    pub stripe_size: usize,
    /// Minimum un-wrapped body size per shard (padded to uniform quantum for traffic-analysis resistance).
    pub min_shard_quantum: usize,
}

impl Default for ShardGeometry {
    fn default() -> Self {
        Self::direct()
    }
}

impl ShardGeometry {
    /// Zero-sharding direct layout (`1 real + 0 rs + 0 decoy = 1 object + .idex`).
    pub const fn direct() -> Self {
        Self {
            real_shards: 1,
            rs_parity_shards: 0,
            decoy_shards: 0,
            stripe_size: 16,
            min_shard_quantum: 0,
        }
    }

    /// Lightweight minimal-sharding layout (`2 real + 0 rs + 1 decoy = 3 shards + .idex`).
    pub const fn lite() -> Self {
        Self {
            real_shards: 2,
            rs_parity_shards: 0,
            decoy_shards: 1,
            stripe_size: 64,
            min_shard_quantum: 256,
        }
    }

    /// Classic covert sharding layout (`8 real + 0 rs + 4 decoy = 12 shards + .idex`).
    pub const fn covert_8_4() -> Self {
        Self {
            real_shards: COVERT_REAL_SHARDS,
            rs_parity_shards: 0,
            decoy_shards: COVERT_DECOY_SHARDS,
            stripe_size: 64,
            min_shard_quantum: 4096,
        }
    }

    /// Multi-cloud Reed-Solomon HA layout (`8 real + 4 rs + 4 decoy = 16 shards + .idex`).
    pub const fn resilient_8_4_4() -> Self {
        Self {
            real_shards: COVERT_REAL_SHARDS,
            rs_parity_shards: 4,
            decoy_shards: COVERT_DECOY_SHARDS,
            stripe_size: 64,
            min_shard_quantum: 4096,
        }
    }

    /// Whether this geometry uses a single unsharded object (`1` real, `0` RS, `0` decoy).
    pub const fn is_single_object(&self) -> bool {
        self.real_shards == 1 && self.rs_parity_shards == 0 && self.decoy_shards == 0
    }

    /// Total coded shards (`K + P = real_shards + rs_parity_shards`).
    pub fn coded_shards(&self) -> u16 {
        self.real_shards + self.rs_parity_shards
    }

    /// Total S3 shard objects emitted per commit (`N - 1 = K + P + D`). Default = `1`.
    pub fn shard_count(&self) -> u16 {
        self.real_shards + self.rs_parity_shards + self.decoy_shards
    }

    /// Total S3 objects including the `.idex` atomic pointer (`N`). Default = `2`.
    pub fn total_objects_n(&self) -> u16 {
        self.shard_count() + 1
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.real_shards >= 1, "real_shards must be >= 1");
        ensure!(
            self.coded_shards() <= 255,
            "real_shards + rs_parity_shards ({}) must not exceed 255 for GF(2^8) Reed-Solomon",
            self.coded_shards()
        );
        ensure!(
            self.shard_count() <= 256,
            "total shards (N - 1) must not exceed 256"
        );
        ensure!(
            self.stripe_size >= 16 && self.stripe_size.is_multiple_of(16),
            "stripe_size must be a multiple of 16 bytes (>= 16)"
        );
        Ok(())
    }
}

/// Logical role of a physical S3 shard slot (local metadata only — NEVER persisted to S3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardRole {
    /// Systematic interleaved AONT data shard (`0..real_shards`).
    Data(usize),
    /// Reed-Solomon GF(2^8) parity shard (`0..rs_parity_shards`).
    Parity(usize),
    /// Camouflage decoy shard (`0..decoy_shards`).
    Decoy(usize),
}

impl ShardRole {
    pub fn is_decoy(self) -> bool {
        matches!(self, ShardRole::Decoy(_))
    }

    pub fn is_coded(self) -> bool {
        !self.is_decoy()
    }
}

/// A single codebook-wrapped shard ready to upload to S3.
#[derive(Debug, Clone)]
pub struct PreparedShard {
    pub slot_index: u16,
    pub s3_key: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub blake3_hash: [u8; 32],
    pub role: ShardRole,
    /// Convenience mirror of `role.is_decoy()` — local bookkeeping only, NEVER written to S3.
    pub is_decoy: bool,
}

/// Complete synthesized batch of `N - 1` shards plus cryptographic commitment.
#[derive(Debug, Clone)]
pub struct ShardBatch {
    pub shards: Vec<PreparedShard>,
    pub shard_root_hash: [u8; 32],
    pub per_shard_wrapped_len: usize,
}

/// Diagnostic stats returned by shard recovery (including Reed-Solomon healing counts).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryStats {
    pub valid_coded_shards: usize,
    pub rs_reconstructed_data_shards: usize,
    pub missing_or_corrupt_coded: usize,
    pub decoys_verified: usize,
}

/// Derive the per-epoch schedule key from `channel_root_key`, `epoch`, `envelope_id`, and `mix_salt`.
pub fn derive_epoch_schedule_key(
    channel_root_key: &[u8; 32],
    channel_id: &str,
    epoch: u64,
    envelope_id: &[u8; 16],
    mix_salt: &[u8; 16],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(SCHEDULE_KEY_DOMAIN);
    h.update(channel_root_key);
    h.update((channel_id.len() as u32).to_be_bytes().as_slice());
    h.update(channel_id.as_bytes());
    h.update(&epoch.to_be_bytes());
    h.update(envelope_id);
    h.update(mix_salt);
    *h.finalize().as_bytes()
}

fn classify_logical(logical_idx: usize, real_n: usize, parity_n: usize) -> ShardRole {
    if logical_idx < real_n {
        ShardRole::Data(logical_idx)
    } else if logical_idx < real_n + parity_n {
        ShardRole::Parity(logical_idx - real_n)
    } else {
        ShardRole::Decoy(logical_idx - real_n - parity_n)
    }
}

/// Synthesize exact `N - 1` equal-sized S3 shards (`real_shards + rs_parity_shards + decoy_shards`)
/// from an AONT-encoded package using stripe interleaving + optional Reed-Solomon GF(2^8) + hybrid codebook wrapping.
pub fn build_shard_batch(
    aont_package: &[u8],
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    namespace: &str,
    epoch: u64,
) -> Result<ShardBatch> {
    build_shard_batch_with_encryption(
        aont_package,
        geometry,
        codebook,
        schedule_key,
        namespace,
        epoch,
        EncryptionMode::U5sv1,
    )
}

/// Synthesize `N - 1` S3 shards with selectable [`EncryptionMode`].
///
/// - `EncryptionMode::U5sv1`: full codebook S-box byte mixing + container wrapping.
/// - `EncryptionMode::None`: skips codebook byte mixing (and skips padding/striping when
///   `geometry.is_single_object()`) for zero-crypto overhead in private-ACL buckets while preserving
///   BLAKE3 `shard_root_hash` integrity verification.
pub fn build_shard_batch_with_encryption(
    aont_package: &[u8],
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    namespace: &str,
    epoch: u64,
    encryption: EncryptionMode,
) -> Result<ShardBatch> {
    geometry.validate()?;

    // Fast path: unencrypted single-object (`1+0+0`) -> zero padding, zero striping, zero S-box wrapping.
    if encryption == EncryptionMode::None && geometry.is_single_object() {
        let (s3_key, content_type) = codebook.derive_object_key(schedule_key, namespace, epoch, 0);
        let bytes = aont_package.to_vec();
        let blake3_hash = *blake3::hash(&bytes).as_bytes();
        let per_shard_wrapped_len = bytes.len();
        let shards = vec![PreparedShard {
            slot_index: 0,
            s3_key,
            content_type,
            bytes,
            blake3_hash,
            role: ShardRole::Data(0),
            is_decoy: false,
        }];
        let shard_root_hash = compute_shard_root_hash(&shards);
        return Ok(ShardBatch {
            shards,
            shard_root_hash,
            per_shard_wrapped_len,
        });
    }

    let real_n = geometry.real_shards as usize;
    let parity_n = geometry.rs_parity_shards as usize;
    let decoy_n = geometry.decoy_shards as usize;
    let total_n = geometry.shard_count() as usize;
    let stripe_size = geometry.stripe_size;

    // Uniform per-shard body length: multiple of stripe_size and >= min_shard_quantum.
    let min_needed_per_shard = aont_package.len().div_ceil(real_n);
    let target = min_needed_per_shard
        .max(geometry.min_shard_quantum)
        .max(stripe_size);
    let per_shard_len = target.div_ceil(stripe_size) * stripe_size;
    let rounds = per_shard_len / stripe_size;
    let total_real_bytes = per_shard_len * real_n;

    // Pad package to exact stripe grid (CSPRNG when encrypted, zero-fill when plaintext).
    let mut padded = Vec::with_capacity(total_real_bytes);
    padded.extend_from_slice(aont_package);
    if padded.len() < total_real_bytes {
        let pad_start = padded.len();
        padded.resize(total_real_bytes, 0);
        if encryption.is_encrypted() {
            OsRng.fill_bytes(&mut padded[pad_start..]);
        }
    }

    // 1. Stripe interleaving across the `real_n` data shards using keyed per-round permutations.
    let mut real_bodies: Vec<Vec<u8>> = (0..real_n).map(|_| vec![0u8; per_shard_len]).collect();
    for round in 0..rounds {
        let perm = keyed_permutation(
            STRIPE_PERM_DOMAIN,
            schedule_key,
            epoch,
            round as u64,
            real_n,
        );
        let round_offset = round * real_n * stripe_size;
        let shard_offset = round * stripe_size;
        for (k, &target_real_shard) in perm.iter().enumerate() {
            let src_start = round_offset + k * stripe_size;
            let src_end = src_start + stripe_size;
            real_bodies[target_real_shard][shard_offset..shard_offset + stripe_size]
                .copy_from_slice(&padded[src_start..src_end]);
        }
    }

    // 2. Optional systematic GF(2^8) Reed-Solomon parity generation (`P` equal-length parity shards).
    let mut parity_bodies: Vec<Vec<u8>> = if parity_n > 0 {
        let rs = ReedSolomon::new(real_n, parity_n)
            .map_err(|e| anyhow!("init Reed-Solomon({real_n}, {parity_n}) failed: {e}"))?;
        let mut parities: Vec<Vec<u8>> = (0..parity_n).map(|_| vec![0u8; per_shard_len]).collect();
        rs.encode_sep(&real_bodies, &mut parities)
            .map_err(|e| anyhow!("Reed-Solomon encode_sep failed: {e}"))?;
        parities
    } else {
        Vec::new()
    };

    // 3. Synthesize `decoy_n` deterministic keyed CSPRNG decoy bodies of identical length.
    let mut decoy_bodies: Vec<Vec<u8>> = Vec::with_capacity(decoy_n);
    for d in 0..decoy_n {
        decoy_bodies.push(generate_decoy_body(
            schedule_key,
            epoch,
            d as u16,
            per_shard_len,
        ));
    }

    // 4. Map (real, parity, decoy) into physical S3 slots `0..total_n` via keyed permutation.
    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    let mut shards = Vec::with_capacity(total_n);
    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let role = classify_logical(logical_idx, real_n, parity_n);
        let raw_body: &[u8] = match role {
            ShardRole::Data(i) => &real_bodies[i],
            ShardRole::Parity(p) => &parity_bodies[p],
            ShardRole::Decoy(d) => &decoy_bodies[d],
        };
        let wrapped = if encryption.is_encrypted() {
            codebook.wrap_shard(schedule_key, epoch, slot_idx as u16, stripe_size, raw_body)
        } else {
            raw_body.to_vec()
        };
        let (s3_key, content_type) =
            codebook.derive_object_key(schedule_key, namespace, epoch, slot_idx as u16);
        let blake3_hash = *blake3::hash(&wrapped).as_bytes();
        shards.push(PreparedShard {
            slot_index: slot_idx as u16,
            s3_key,
            content_type,
            bytes: wrapped,
            blake3_hash,
            role,
            is_decoy: role.is_decoy(),
        });
    }

    // Clear temporary parity buffers (just tidy)
    parity_bodies.clear();

    let per_shard_wrapped_len = shards[0].bytes.len();
    debug_assert!(
        shards
            .iter()
            .all(|s| s.bytes.len() == per_shard_wrapped_len)
    );

    let shard_root_hash = compute_shard_root_hash(&shards);

    Ok(ShardBatch {
        shards,
        shard_root_hash,
        per_shard_wrapped_len,
    })
}

/// Plan the expected S3 object keys and logical roles for an epoch.
#[derive(Debug, Clone)]
pub struct PlannedSlot {
    pub slot_index: u16,
    pub s3_key: String,
    pub content_type: String,
    pub role: ShardRole,
    pub is_decoy: bool,
}

pub fn plan_epoch_slots(
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    namespace: &str,
    epoch: u64,
) -> Result<Vec<PlannedSlot>> {
    geometry.validate()?;
    let real_n = geometry.real_shards as usize;
    let parity_n = geometry.rs_parity_shards as usize;
    let total_n = geometry.shard_count() as usize;
    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    let mut out = Vec::with_capacity(total_n);
    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let role = classify_logical(logical_idx, real_n, parity_n);
        let (s3_key, content_type) =
            codebook.derive_object_key(schedule_key, namespace, epoch, slot_idx as u16);
        out.push(PlannedSlot {
            slot_index: slot_idx as u16,
            s3_key,
            content_type,
            role,
            is_decoy: role.is_decoy(),
        });
    }
    Ok(out)
}

/// Recover the exact AONT package from downloaded S3 shards (`slot_index -> wrapped_bytes`).
///
/// Backwards-compatible wrapper around [`recover_aont_package_with_stats`].
pub fn recover_aont_package(
    downloaded: &HashMap<u16, Vec<u8>>,
    aont_len: usize,
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    epoch: u64,
    expected_root_hash: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    let (pkg, _stats) = recover_aont_package_with_stats(
        downloaded,
        aont_len,
        geometry,
        codebook,
        schedule_key,
        epoch,
        expected_root_hash,
    )?;
    Ok(pkg)
}

/// Recover the exact AONT package with Reed-Solomon erasure healing and detailed diagnostics.
pub fn recover_aont_package_with_stats(
    downloaded: &HashMap<u16, Vec<u8>>,
    aont_len: usize,
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    epoch: u64,
    expected_root_hash: Option<[u8; 32]>,
) -> Result<(Vec<u8>, RecoveryStats)> {
    recover_aont_package_with_encryption(
        downloaded,
        aont_len,
        geometry,
        codebook,
        schedule_key,
        epoch,
        expected_root_hash,
        EncryptionMode::U5sv1,
    )
}

/// Recover the exact package (AONT or plaintext) matching [`build_shard_batch_with_encryption`].
#[allow(clippy::too_many_arguments)]
pub fn recover_aont_package_with_encryption(
    downloaded: &HashMap<u16, Vec<u8>>,
    aont_len: usize,
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    epoch: u64,
    expected_root_hash: Option<[u8; 32]>,
    encryption: EncryptionMode,
) -> Result<(Vec<u8>, RecoveryStats)> {
    geometry.validate()?;

    let real_n = geometry.real_shards as usize;
    let parity_n = geometry.rs_parity_shards as usize;
    let coded_n = real_n + parity_n;
    let total_n = geometry.shard_count() as usize;
    let stripe_size = geometry.stripe_size;

    // Strict root hash verification when RS is off (or fast-path when all shards are healthy).
    if parity_n == 0
        && let Some(expected_root) = expected_root_hash
        && downloaded.len() == total_n
    {
        let mut h = blake3::Hasher::new_derive_key(SHARD_ROOT_DOMAIN);
        for slot_idx in 0..total_n {
            let bytes = downloaded
                .get(&(slot_idx as u16))
                .ok_or_else(|| anyhow!("missing shard at slot {slot_idx}"))?;
            h.update(&(slot_idx as u16).to_be_bytes());
            h.update(blake3::hash(bytes).as_bytes());
        }
        let actual_root = *h.finalize().as_bytes();
        ensure!(
            bool::from(actual_root.ct_eq(&expected_root)),
            "shard root hash commitment mismatch (active S3 tampering detected)"
        );
    }

    // Fast path: unencrypted single-object (`1+0+0`) directly returns the exact stored object bytes.
    if encryption == EncryptionMode::None && geometry.is_single_object() {
        let raw = downloaded
            .get(&0)
            .ok_or_else(|| anyhow!("missing required single payload object (slot 0)"))?;
        ensure!(
            raw.len() == aont_len,
            "single plaintext object length mismatch (declared={aont_len}, actual={})",
            raw.len()
        );
        return Ok((
            raw.clone(),
            RecoveryStats {
                valid_coded_shards: 1,
                rs_reconstructed_data_shards: 0,
                missing_or_corrupt_coded: 0,
                decoys_verified: 0,
            },
        ));
    }

    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    let mut coded_opt: Vec<Option<Vec<u8>>> = vec![None; coded_n];
    let mut expected_body_len: Option<usize> = None;
    let mut stats = RecoveryStats::default();

    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let slot_u16 = slot_idx as u16;
        let role = classify_logical(logical_idx, real_n, parity_n);

        match role {
            ShardRole::Data(idx) | ShardRole::Parity(idx) => {
                let coded_pos = match role {
                    ShardRole::Data(_) => idx,
                    ShardRole::Parity(_) => real_n + idx,
                    ShardRole::Decoy(_) => unreachable!(),
                };
                let Some(wrapped) = downloaded.get(&slot_u16) else {
                    stats.missing_or_corrupt_coded += 1;
                    if parity_n == 0 {
                        anyhow::bail!(
                            "missing required real shard (slot {slot_u16}); cannot recover partial capture"
                        );
                    }
                    continue;
                };
                let unwrapped_res = if encryption.is_encrypted() {
                    codebook.unwrap_shard(schedule_key, epoch, slot_u16, stripe_size, wrapped)
                } else {
                    Ok(wrapped.clone())
                };
                match unwrapped_res {
                    Ok(raw) if !raw.is_empty() && raw.len().is_multiple_of(stripe_size) => {
                        if let Some(prev_len) = expected_body_len {
                            if raw.len() != prev_len {
                                stats.missing_or_corrupt_coded += 1;
                                if parity_n == 0 {
                                    anyhow::bail!(
                                        "inconsistent real shard length ({} != {prev_len})",
                                        raw.len()
                                    );
                                }
                                continue;
                            }
                        } else {
                            expected_body_len = Some(raw.len());
                        }
                        coded_opt[coded_pos] = Some(raw);
                        stats.valid_coded_shards += 1;
                    }
                    Ok(_) | Err(_) if parity_n > 0 => {
                        // In RS mode, a corrupted/tampered coded shard is treated as an erasure and healed!
                        stats.missing_or_corrupt_coded += 1;
                    }
                    Err(e) => return Err(e),
                    Ok(raw) => {
                        anyhow::bail!(
                            "unwrapped real shard length ({}) not aligned to stripe_size ({stripe_size})",
                            raw.len()
                        );
                    }
                }
            }
            ShardRole::Decoy(decoy_idx) => {
                if let Some(decoy_wrapped) = downloaded.get(&slot_u16) {
                    let unwrapped_decoy = if encryption.is_encrypted() {
                        codebook.unwrap_shard(
                            schedule_key,
                            epoch,
                            slot_u16,
                            stripe_size,
                            decoy_wrapped,
                        )
                    } else {
                        Ok(decoy_wrapped.clone())
                    };
                    let check_res = unwrapped_decoy.and_then(|decoy_raw| {
                        let expected_decoy = generate_decoy_body(
                            schedule_key,
                            epoch,
                            decoy_idx as u16,
                            decoy_raw.len(),
                        );
                        ensure!(
                            bool::from(decoy_raw.ct_eq(&expected_decoy)),
                            "decoy shard at slot {slot_u16} was tampered with on S3"
                        );
                        Ok(())
                    });
                    match check_res {
                        Ok(()) => stats.decoys_verified += 1,
                        Err(e) if parity_n == 0 => return Err(e),
                        Err(_) => {
                            // In RS fault-tolerant mode, corrupted decoy doesn't block data recovery.
                        }
                    }
                }
            }
        }
    }

    ensure!(
        stats.valid_coded_shards >= real_n,
        "insufficient valid coded shards ({} < required {real_n}); AONT threshold prevents partial recovery",
        stats.valid_coded_shards
    );

    // Count how many systematic data shards (`0..real_n`) are missing and invoke Reed-Solomon if needed.
    let missing_data = coded_opt[..real_n].iter().filter(|s| s.is_none()).count();
    if missing_data > 0 {
        ensure!(
            parity_n > 0,
            "missing {missing_data} data shards with Reed-Solomon disabled"
        );
        let rs = ReedSolomon::new(real_n, parity_n)
            .map_err(|e| anyhow!("init Reed-Solomon({real_n}, {parity_n}) failed: {e}"))?;
        rs.reconstruct_data(&mut coded_opt)
            .map_err(|e| anyhow!("Reed-Solomon data reconstruction failed: {e}"))?;
        stats.rs_reconstructed_data_shards = missing_data;
    }

    let per_shard_len = expected_body_len.context("no valid coded shards decoded")?;
    let rounds = per_shard_len / stripe_size;
    let total_real_bytes = per_shard_len * real_n;
    ensure!(
        aont_len <= total_real_bytes,
        "declared aont_len ({aont_len}) exceeds interleaved capacity ({total_real_bytes})"
    );

    let mut reconstructed = vec![0u8; total_real_bytes];
    for round in 0..rounds {
        let perm = keyed_permutation(
            STRIPE_PERM_DOMAIN,
            schedule_key,
            epoch,
            round as u64,
            real_n,
        );
        let round_offset = round * real_n * stripe_size;
        let shard_offset = round * stripe_size;
        for (k, &source_real_shard) in perm.iter().enumerate() {
            let shard_buf = coded_opt[source_real_shard]
                .as_ref()
                .expect("all real data shards reconstructed");
            let dst_start = round_offset + k * stripe_size;
            reconstructed[dst_start..dst_start + stripe_size]
                .copy_from_slice(&shard_buf[shard_offset..shard_offset + stripe_size]);
        }
    }

    reconstructed.truncate(aont_len);
    Ok((reconstructed, stats))
}

fn compute_shard_root_hash(shards: &[PreparedShard]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(SHARD_ROOT_DOMAIN);
    for shard in shards {
        h.update(&shard.slot_index.to_be_bytes());
        h.update(&shard.blake3_hash);
    }
    *h.finalize().as_bytes()
}

fn generate_decoy_body(schedule_key: &[u8; 32], epoch: u64, decoy_idx: u16, len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_derive_key(DECOY_BODY_DOMAIN);
    h.update(schedule_key);
    h.update(&epoch.to_be_bytes());
    h.update(&decoy_idx.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut out = vec![0u8; len];
    xof.fill(&mut out);
    out
}

pub(crate) fn keyed_permutation(
    domain: &str,
    schedule_key: &[u8; 32],
    epoch: u64,
    round: u64,
    n: usize,
) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..n).collect();
    if n <= 1 {
        return perm;
    }
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(schedule_key);
    h.update(&epoch.to_be_bytes());
    h.update(&round.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut buf = vec![0u8; n * 4];
    xof.fill(&mut buf);

    for i in (1..n).rev() {
        let off = i * 4;
        let r = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let j = r % (i + 1);
        perm.swap(i, j);
    }
    perm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aont::{aont_decode, aont_encode};

    #[test]
    fn default_direct_no_sharding_and_lite_minimal_sharding_roundtrip() {
        let cb = Codebook::builtin();
        let sched =
            derive_epoch_schedule_key(&[0x42; 32], "direct-ch", 1, &[0x10; 16], &[0x20; 16]);

        // 1. Default Direct (1+0+0) encrypted
        let geom_direct = ShardGeometry::default();
        assert_eq!(geom_direct, ShardGeometry::direct());
        assert_eq!(geom_direct.shard_count(), 1);
        assert_eq!(geom_direct.total_objects_n(), 2);
        let aont = aont_encode(b"single-object encrypted payload").unwrap();
        let batch1 = build_shard_batch(&aont, geom_direct, &cb, &sched, "ns", 1).unwrap();
        assert_eq!(batch1.shards.len(), 1);
        let map1: HashMap<u16, Vec<u8>> = batch1
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        let rec1 = recover_aont_package(
            &map1,
            aont.len(),
            geom_direct,
            &cb,
            &sched,
            1,
            Some(batch1.shard_root_hash),
        )
        .unwrap();
        assert_eq!(
            aont_decode(&rec1).unwrap(),
            b"single-object encrypted payload"
        );

        // 2. Direct (1+0+0) unencrypted (private bucket raw mode -> exact byte length, zero overhead!)
        let plain = b"raw-unencrypted-private-bucket-bytes";
        let batch_plain = build_shard_batch_with_encryption(
            plain,
            geom_direct,
            &cb,
            &sched,
            "ns",
            2,
            EncryptionMode::None,
        )
        .unwrap();
        assert_eq!(batch_plain.shards.len(), 1);
        assert_eq!(batch_plain.shards[0].bytes, plain);
        let map_plain: HashMap<u16, Vec<u8>> =
            HashMap::from([(0u16, batch_plain.shards[0].bytes.clone())]);
        let (rec_plain, _) = recover_aont_package_with_encryption(
            &map_plain,
            plain.len(),
            geom_direct,
            &cb,
            &sched,
            2,
            Some(batch_plain.shard_root_hash),
            EncryptionMode::None,
        )
        .unwrap();
        assert_eq!(rec_plain, plain);

        // 3. Lite minimal sharding (2 real + 1 decoy = 3 shards)
        let geom_lite = ShardGeometry::lite();
        assert_eq!(geom_lite.shard_count(), 3);
        let batch3 = build_shard_batch(&aont, geom_lite, &cb, &sched, "ns", 3).unwrap();
        assert_eq!(batch3.shards.len(), 3);
        assert_eq!(batch3.shards.iter().filter(|s| !s.is_decoy).count(), 2);
        assert_eq!(batch3.shards.iter().filter(|s| s.is_decoy).count(), 1);
        let map3: HashMap<u16, Vec<u8>> = batch3
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        let rec3 = recover_aont_package(
            &map3,
            aont.len(),
            geom_lite,
            &cb,
            &sched,
            3,
            Some(batch3.shard_root_hash),
        )
        .unwrap();
        assert_eq!(
            aont_decode(&rec3).unwrap(),
            b"single-object encrypted payload"
        );
    }

    #[test]
    fn covert_8_real_4_decoy_n_minus_1_roundtrip() {
        let geom = ShardGeometry::covert_8_4();
        assert_eq!(geom.real_shards, 8);
        assert_eq!(geom.rs_parity_shards, 0);
        assert_eq!(geom.decoy_shards, 4);
        assert_eq!(geom.shard_count(), 12);
        assert_eq!(geom.total_objects_n(), 13);

        let cb = Codebook::builtin();
        let sched = derive_epoch_schedule_key(&[0x55; 32], "ch-alpha", 1, &[0xAA; 16], &[0xBB; 16]);
        let secret = b"U5SV1 full end-to-end encrypted secret payload with 8 real + 4 decoy shards";
        let aont = aont_encode(secret).unwrap();

        let batch = build_shard_batch(&aont, geom, &cb, &sched, "ns", 1).unwrap();
        assert_eq!(batch.shards.len(), 12);
        assert_eq!(batch.shards.iter().filter(|s| !s.is_decoy).count(), 8);
        assert_eq!(batch.shards.iter().filter(|s| s.is_decoy).count(), 4);

        let first_len = batch.shards[0].bytes.len();
        assert!(batch.shards.iter().all(|s| s.bytes.len() == first_len));

        let full_map: HashMap<u16, Vec<u8>> = batch
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        let rec_aont = recover_aont_package(
            &full_map,
            aont.len(),
            geom,
            &cb,
            &sched,
            1,
            Some(batch.shard_root_hash),
        )
        .unwrap();
        assert_eq!(aont_decode(&rec_aont).unwrap(), secret);

        let real_only: HashMap<u16, Vec<u8>> = batch
            .shards
            .iter()
            .filter(|s| !s.is_decoy)
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        let rec_fast =
            recover_aont_package(&real_only, aont.len(), geom, &cb, &sched, 1, None).unwrap();
        assert_eq!(aont_decode(&rec_fast).unwrap(), secret);
    }

    #[test]
    fn missing_any_real_shard_or_tampering_decoy_fails() {
        let geom = ShardGeometry::covert_8_4();
        let cb = Codebook::builtin();
        let sched = derive_epoch_schedule_key(&[0x77; 32], "ch-beta", 9, &[0x11; 16], &[0x22; 16]);
        let aont = aont_encode(b"mitm capture test").unwrap();
        let batch = build_shard_batch(&aont, geom, &cb, &sched, "ns", 9).unwrap();

        let real_slot = batch
            .shards
            .iter()
            .find(|s| !s.is_decoy)
            .unwrap()
            .slot_index;
        let mut missing_one: HashMap<u16, Vec<u8>> = batch
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        missing_one.remove(&real_slot);
        assert!(
            recover_aont_package(&missing_one, aont.len(), geom, &cb, &sched, 9, None).is_err()
        );

        let decoy_slot = batch.shards.iter().find(|s| s.is_decoy).unwrap().slot_index;
        let mut tampered_decoy: HashMap<u16, Vec<u8>> = batch
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        tampered_decoy.get_mut(&decoy_slot).unwrap()[40] ^= 0xFF;
        assert!(
            recover_aont_package(
                &tampered_decoy,
                aont.len(),
                geom,
                &cb,
                &sched,
                9,
                Some(batch.shard_root_hash)
            )
            .is_err()
        );
    }

    #[test]
    fn reed_solomon_recovers_missing_and_corrupted_shards_and_enforces_aont_threshold() {
        // 8 real data + 4 RS parity + 4 decoy = 16 equal-sized shards (tolerates losing ANY 4 coded shards!)
        let geom = ShardGeometry {
            real_shards: 8,
            rs_parity_shards: 4,
            decoy_shards: 4,
            stripe_size: 64,
            min_shard_quantum: 512,
        };
        assert_eq!(geom.shard_count(), 16);
        assert_eq!(geom.coded_shards(), 12);

        let cb = Codebook::builtin();
        let sched = derive_epoch_schedule_key(&[0x33; 32], "rs-ops", 5, &[0x44; 16], &[0x55; 16]);
        let secret = vec![0xABu8; 9_500];
        let aont = aont_encode(&secret).unwrap();

        let batch = build_shard_batch(&aont, geom, &cb, &sched, "ha", 5).unwrap();
        assert_eq!(batch.shards.len(), 16);
        let first_len = batch.shards[0].bytes.len();
        assert!(batch.shards.iter().all(|s| s.bytes.len() == first_len));

        // Drop 3 data shards AND actively corrupt 1 data shard (= 4 total losses, right at RS limit!)
        let data_slots: Vec<u16> = batch
            .shards
            .iter()
            .filter(|s| matches!(s.role, ShardRole::Data(_)))
            .map(|s| s.slot_index)
            .collect();
        let mut degraded: HashMap<u16, Vec<u8>> = batch
            .shards
            .iter()
            .map(|s| (s.slot_index, s.bytes.clone()))
            .collect();
        degraded.remove(&data_slots[0]);
        degraded.remove(&data_slots[1]);
        degraded.remove(&data_slots[2]);
        degraded.get_mut(&data_slots[3]).unwrap()[48] ^= 0x55; // active bit-flip corruption!

        let (rec_aont, stats) =
            recover_aont_package_with_stats(&degraded, aont.len(), geom, &cb, &sched, 5, None)
                .unwrap();
        assert_eq!(stats.rs_reconstructed_data_shards, 4);
        assert_eq!(stats.missing_or_corrupt_coded, 4);
        assert_eq!(aont_decode(&rec_aont).unwrap(), secret);

        // Drop 1 more coded shard (5 total losses -> only 7 < K=8 remain) -> MUST fail cleanly!
        degraded.remove(&data_slots[4]);
        assert!(
            recover_aont_package_with_stats(&degraded, aont.len(), geom, &cb, &sched, 5, None)
                .is_err()
        );
    }
}

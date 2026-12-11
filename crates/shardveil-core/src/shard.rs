//! Fixed `(N - 1)` S3 Shard Synthesis: Stripe Interleaving + 8 Real / 4 Decoy Shards.
//!
//! Layout overview (default profile: `N = 13` total objects = `N - 1 = 12` S3 shards + `1` `.idex` pointer):
//! - **8 Real Shards**: Carry stripe-interleaved AONT blocks across keyed per-round Fisher-Yates permutations.
//! - **4 Decoy Shards**: Keyed deterministic CSPRNG noise wrapped with the exact same codebook
//!   headers, trailers, byte-mixing tables, and identical byte lengths as real shards.
//! - **Keyed Slot Permutation**: Real and decoy shards are mapped across slots `0..(N - 1)` via a
//!   keyed permutation per epoch so an S3 observer cannot identify which slots are real.

use crate::codebook::Codebook;
use anyhow::{Result, ensure};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

pub const DEFAULT_REAL_SHARDS: u16 = 8;
pub const DEFAULT_DECOY_SHARDS: u16 = 4;
pub const DEFAULT_TOTAL_OBJECTS_N: u16 = DEFAULT_REAL_SHARDS + DEFAULT_DECOY_SHARDS + 1; // 13 -> N-1 = 12 shards + 1 .idex
pub const DEFAULT_STRIPE_SIZE: usize = 64;
pub const DEFAULT_MIN_SHARD_QUANTUM: usize = 4096;

const SCHEDULE_KEY_DOMAIN: &str = "shardveil-epoch-schedule-v1";
const STRIPE_PERM_DOMAIN: &str = "shardveil-stripe-perm-v1";
const SLOT_PERM_DOMAIN: &str = "shardveil-slot-perm-v1";
const DECOY_BODY_DOMAIN: &str = "shardveil-decoy-body-v1";
const SHARD_ROOT_DOMAIN: &str = "shardveil-shard-root-v1";

/// Parameters defining the fixed `N - 1` shard geometry (`real_shards + decoy_shards = N - 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardGeometry {
    pub real_shards: u16,
    pub decoy_shards: u16,
    pub stripe_size: usize,
    /// Minimum un-wrapped body size per shard (padded to uniform quantum for traffic-analysis resistance).
    pub min_shard_quantum: usize,
}

impl Default for ShardGeometry {
    fn default() -> Self {
        Self {
            real_shards: DEFAULT_REAL_SHARDS,
            decoy_shards: DEFAULT_DECOY_SHARDS,
            stripe_size: DEFAULT_STRIPE_SIZE,
            min_shard_quantum: DEFAULT_MIN_SHARD_QUANTUM,
        }
    }
}

impl ShardGeometry {
    /// Total S3 shard objects emitted per commit (`N - 1`). Default = `12` (8 real + 4 decoy).
    pub fn shard_count(&self) -> u16 {
        self.real_shards + self.decoy_shards
    }

    /// Total S3 objects including the `.idex` atomic pointer (`N`). Default = `13`.
    pub fn total_objects_n(&self) -> u16 {
        self.shard_count() + 1
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.real_shards >= 2,
            "real_shards must be >= 2 for stripe interleaving"
        );
        ensure!(
            self.decoy_shards >= 1,
            "decoy_shards must be >= 1 for decoy camouflage"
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

/// A single codebook-wrapped shard ready to upload to S3.
#[derive(Debug, Clone)]
pub struct PreparedShard {
    pub slot_index: u16,
    pub s3_key: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub blake3_hash: [u8; 32],
    /// Local bookkeeping only — NEVER serialized to S3 or `.idex`.
    pub is_decoy: bool,
}

/// Complete synthesized batch of `N - 1` shards plus cryptographic commitment.
#[derive(Debug, Clone)]
pub struct ShardBatch {
    pub shards: Vec<PreparedShard>,
    pub shard_root_hash: [u8; 32],
    pub per_shard_wrapped_len: usize,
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

/// Synthesize exact `N - 1` equal-sized S3 shards (default 8 real + 4 decoy = 12)
/// from an AONT-encoded package using stripe interleaving + hybrid codebook wrapping.
pub fn build_shard_batch(
    aont_package: &[u8],
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    namespace: &str,
    epoch: u64,
) -> Result<ShardBatch> {
    geometry.validate()?;

    let real_n = geometry.real_shards as usize;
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

    // Pad AONT package to exact stripe grid with CSPRNG bytes.
    let mut padded = Vec::with_capacity(total_real_bytes);
    padded.extend_from_slice(aont_package);
    if padded.len() < total_real_bytes {
        let pad_start = padded.len();
        padded.resize(total_real_bytes, 0);
        OsRng.fill_bytes(&mut padded[pad_start..]);
    }

    // Stripe interleaving across the `real_n` shards using keyed per-round permutations.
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

    // Synthesize `decoy_n` deterministic keyed CSPRNG decoy bodies of identical length.
    let mut decoy_bodies: Vec<Vec<u8>> = Vec::with_capacity(decoy_n);
    for d in 0..decoy_n {
        let body = generate_decoy_body(schedule_key, epoch, d as u16, per_shard_len);
        decoy_bodies.push(body);
    }

    // Map (real 0..real_n, decoy 0..decoy_n) into physical S3 slot indices 0..total_n.
    // `slot_map[slot] = logical_idx`, where `logical_idx < real_n` is real and `>= real_n` is decoy.
    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    let mut shards = Vec::with_capacity(total_n);
    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let (raw_body, is_decoy) = if logical_idx < real_n {
            (&real_bodies[logical_idx], false)
        } else {
            (&decoy_bodies[logical_idx - real_n], true)
        };
        let wrapped =
            codebook.wrap_shard(schedule_key, epoch, slot_idx as u16, stripe_size, raw_body);
        let (s3_key, content_type) =
            codebook.derive_object_key(schedule_key, namespace, epoch, slot_idx as u16);
        let blake3_hash = *blake3::hash(&wrapped).as_bytes();
        shards.push(PreparedShard {
            slot_index: slot_idx as u16,
            s3_key,
            content_type,
            bytes: wrapped,
            blake3_hash,
            is_decoy,
        });
    }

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

/// Plan the expected S3 object keys and real/decoy classification for an epoch.
#[derive(Debug, Clone)]
pub struct PlannedSlot {
    pub slot_index: u16,
    pub s3_key: String,
    pub content_type: String,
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
    let total_n = geometry.shard_count() as usize;
    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    let mut out = Vec::with_capacity(total_n);
    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let (s3_key, content_type) =
            codebook.derive_object_key(schedule_key, namespace, epoch, slot_idx as u16);
        out.push(PlannedSlot {
            slot_index: slot_idx as u16,
            s3_key,
            content_type,
            is_decoy: logical_idx >= real_n,
        });
    }
    Ok(out)
}

/// Recover the exact AONT package from downloaded S3 shards (`slot_index -> wrapped_bytes`).
///
/// - Verifies that ALL `real_shards` are present and intact.
/// - If `expected_root_hash` is provided AND all `N - 1` shards were downloaded (stealth cover read),
///   verifies the root commitment across ALL real + decoy shards (detecting tampering of even decoy objects!).
/// - If any decoy shard is present in `downloaded`, verifies its deterministic codebook wrapper & body
///   to detect active S3 intrusion/tampering.
pub fn recover_aont_package(
    downloaded: &HashMap<u16, Vec<u8>>,
    aont_len: usize,
    geometry: ShardGeometry,
    codebook: &Codebook,
    schedule_key: &[u8; 32],
    epoch: u64,
    expected_root_hash: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    geometry.validate()?;

    let real_n = geometry.real_shards as usize;
    let total_n = geometry.shard_count() as usize;
    let stripe_size = geometry.stripe_size;
    let slot_map = keyed_permutation(SLOT_PERM_DOMAIN, schedule_key, epoch, 0, total_n);

    // If all N-1 shards are available and root hash is pinned, verify root commitment first.
    if let Some(expected_root) = expected_root_hash
        && downloaded.len() == total_n
    {
        let mut h = blake3::Hasher::new_derive_key(SHARD_ROOT_DOMAIN);
        for slot_idx in 0..total_n {
            let bytes = downloaded
                .get(&(slot_idx as u16))
                .ok_or_else(|| anyhow::anyhow!("missing shard at slot {slot_idx}"))?;
            h.update(&(slot_idx as u16).to_be_bytes());
            h.update(blake3::hash(bytes).as_bytes());
        }
        let actual_root = *h.finalize().as_bytes();
        ensure!(
            bool::from(actual_root.ct_eq(&expected_root)),
            "shard root hash commitment mismatch (active S3 tampering detected)"
        );
    }

    let mut real_bodies: Vec<Option<Vec<u8>>> = vec![None; real_n];
    let mut expected_body_len: Option<usize> = None;

    for (slot_idx, &logical_idx) in slot_map.iter().enumerate() {
        let slot_u16 = slot_idx as u16;
        if logical_idx < real_n {
            let wrapped = downloaded.get(&slot_u16).ok_or_else(|| {
                anyhow::anyhow!(
                    "missing required real shard (slot {slot_u16}); AONT cannot recover partial capture"
                )
            })?;
            let raw = codebook.unwrap_shard(schedule_key, epoch, slot_u16, stripe_size, wrapped)?;
            ensure!(
                !raw.is_empty() && raw.len().is_multiple_of(stripe_size),
                "unwrapped real shard length ({}) not aligned to stripe_size ({stripe_size})",
                raw.len()
            );
            if let Some(prev_len) = expected_body_len {
                ensure!(
                    raw.len() == prev_len,
                    "inconsistent real shard length ({} != {prev_len})",
                    raw.len()
                );
            } else {
                expected_body_len = Some(raw.len());
            }
            real_bodies[logical_idx] = Some(raw);
        } else if let Some(decoy_wrapped) = downloaded.get(&slot_u16) {
            // Optional decoy verification: detects tampering even on decoy objects!
            let decoy_raw =
                codebook.unwrap_shard(schedule_key, epoch, slot_u16, stripe_size, decoy_wrapped)?;
            let expected_decoy = generate_decoy_body(
                schedule_key,
                epoch,
                (logical_idx - real_n) as u16,
                decoy_raw.len(),
            );
            ensure!(
                bool::from(decoy_raw.ct_eq(&expected_decoy)),
                "decoy shard at slot {slot_u16} was tampered with on S3"
            );
        }
    }

    let per_shard_len =
        expected_body_len.ok_or_else(|| anyhow::anyhow!("no real shards decoded"))?;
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
            let shard_buf = real_bodies[source_real_shard]
                .as_ref()
                .expect("checked all real shards present");
            let dst_start = round_offset + k * stripe_size;
            reconstructed[dst_start..dst_start + stripe_size]
                .copy_from_slice(&shard_buf[shard_offset..shard_offset + stripe_size]);
        }
    }

    reconstructed.truncate(aont_len);
    Ok(reconstructed)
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

fn keyed_permutation(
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
    fn default_8_real_4_decoy_n_minus_1_roundtrip() {
        let geom = ShardGeometry::default();
        assert_eq!(geom.real_shards, 8);
        assert_eq!(geom.decoy_shards, 4);
        assert_eq!(geom.shard_count(), 12); // N - 1 = 12
        assert_eq!(geom.total_objects_n(), 13); // N = 13 (12 shards + .idex)

        let cb = Codebook::builtin();
        let sched = derive_epoch_schedule_key(&[0x55; 32], "ch-alpha", 1, &[0xAA; 16], &[0xBB; 16]);
        let secret = b"U5SV1 full end-to-end encrypted secret payload with 8 real + 4 decoy shards";
        let aont = aont_encode(secret).unwrap();

        let batch = build_shard_batch(&aont, geom, &cb, &sched, "ns", 1).unwrap();
        assert_eq!(batch.shards.len(), 12);
        assert_eq!(batch.shards.iter().filter(|s| !s.is_decoy).count(), 8);
        assert_eq!(batch.shards.iter().filter(|s| s.is_decoy).count(), 4);

        // All 12 shards must have identical byte length (uniform camouflage!)
        let first_len = batch.shards[0].bytes.len();
        assert!(batch.shards.iter().all(|s| s.bytes.len() == first_len));

        // Full 12-shard stealth recovery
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

        // Real-only recovery (e.g. performance mode skipping decoy GETs) also works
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
        let geom = ShardGeometry::default();
        let cb = Codebook::builtin();
        let sched = derive_epoch_schedule_key(&[0x77; 32], "ch-beta", 9, &[0x11; 16], &[0x22; 16]);
        let aont = aont_encode(b"mitm capture test").unwrap();
        let batch = build_shard_batch(&aont, geom, &cb, &sched, "ns", 9).unwrap();

        // Drop 1 real shard -> must fail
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

        // Tamper 1 decoy shard -> detected!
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
}

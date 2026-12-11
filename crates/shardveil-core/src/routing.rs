//! Multi-Bucket Horizontal Shard Routing & Mirrored `.idex` Atomic Pointer Management.
//!
//! Distributes the `N - 1` shards (real data, optional Reed-Solomon parity, and decoy shards)
//! horizontally across multiple independent S3 buckets / cloud providers (e.g. AWS S3 + Cloudflare R2
//! + MinIO + self-hosted `shardveil-s3`).
//!
//! ## Keyed Role-Balanced Spread (`RoutingPolicy::KeyedSpread`)
//! Balances coded shards (`K + P`) and decoy shards (`D`) evenly across buckets before applying a
//! keyed per-epoch permutation:
//! - **Anti-Single-Cloud Decryption**: With 3 buckets and `8 data + 4 RS + 4 decoy`, every cloud
//!   provider receives **exact 4 coded shards `< K = 8`**, making single-cloud AONT inversion impossible.
//! - **Deterministic Single-Cloud Failover**: Losing ANY 1 of the 3 cloud providers loses at most
//!   `4 = P` coded shards, guaranteeing **100% deterministic Reed-Solomon recovery** alongside mirrored `.idex`!

use crate::idex::{IdexDocument, IdexMagic, decode_idex_with_policy, peek_idex_magic};
use crate::s3_client::{PutCondition, PutOutcomeStatus, S3Client};
use crate::shard::{PlannedSlot, ShardRole, keyed_permutation};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const BUCKET_ROUTE_CODED_DOMAIN: &str = "shardveil-bucket-route-coded-v1";
const BUCKET_ROUTE_DECOY_DOMAIN: &str = "shardveil-bucket-route-decoy-v1";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingPolicy {
    /// Keyed per-epoch role-balanced spread across all buckets (recommended default).
    #[default]
    KeyedSpread,
    /// Deterministic round-robin assignment by physical slot index.
    RoundRobin,
    /// Proportional weighted distribution across buckets by configured weights.
    Weighted,
}

impl RoutingPolicy {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "keyed-spread" | "spread" | "keyed" => Ok(Self::KeyedSpread),
            "round-robin" | "rr" => Ok(Self::RoundRobin),
            "weighted" => Ok(Self::Weighted),
            other => bail!(
                "unknown routing policy '{other}'; expected keyed-spread, round-robin, or weighted"
            ),
        }
    }
}

/// A single S3 backend target inside a [`BucketRouter`].
#[derive(Clone)]
pub struct BucketTarget {
    pub name: String,
    pub s3: S3Client,
    pub weight: u32,
    /// Whether this bucket stores a mirrored copy of `.idex` for cloud-outage failover.
    pub mirror_idex: bool,
}

/// Result of reading the highest valid authenticated `.idex` across primary + mirror buckets.
#[derive(Debug, Clone)]
pub struct FetchedIdex {
    pub bucket_index: usize,
    pub bucket_name: String,
    pub etag: String,
    pub raw_bytes: Vec<u8>,
    pub magic: IdexMagic,
    pub document: IdexDocument,
}

/// Multi-bucket horizontal router managing `1..M` S3 targets.
#[derive(Clone)]
pub struct BucketRouter {
    targets: Vec<BucketTarget>,
    policy: RoutingPolicy,
}

impl BucketRouter {
    /// Construct a single-bucket router (zero overhead vs direct `S3Client`).
    pub fn single(s3: S3Client) -> Self {
        let name = s3.config().bucket.clone();
        Self {
            targets: vec![BucketTarget {
                name,
                s3,
                weight: 1,
                mirror_idex: true,
            }],
            policy: RoutingPolicy::KeyedSpread,
        }
    }

    pub fn new(targets: Vec<BucketTarget>, policy: RoutingPolicy) -> Result<Self> {
        ensure!(
            !targets.is_empty(),
            "BucketRouter requires at least one S3 bucket target"
        );
        for t in &targets {
            ensure!(t.weight >= 1, "bucket '{}' weight must be >= 1", t.name);
        }
        Ok(Self { targets, policy })
    }

    pub fn targets(&self) -> &[BucketTarget] {
        &self.targets
    }

    pub fn primary(&self) -> &S3Client {
        &self.targets[0].s3
    }

    pub fn policy(&self) -> RoutingPolicy {
        self.policy
    }

    pub fn bucket_count(&self) -> usize {
        self.targets.len()
    }

    pub async fn ensure_all_buckets(&self) -> Result<()> {
        for t in &self.targets {
            t.s3.ensure_bucket().await?;
        }
        Ok(())
    }

    /// Deterministically map each slot in `slots` (indexed by `slot.slot_index`) to a bucket index `0..targets.len()`.
    pub fn route_slots(
        &self,
        schedule_key: &[u8; 32],
        epoch: u64,
        slots: &[PlannedSlot],
    ) -> Vec<usize> {
        let m = self.targets.len();
        if m == 1 {
            return vec![0; slots.len()];
        }

        let mut assignment = vec![0usize; slots.len()];
        match self.policy {
            RoutingPolicy::RoundRobin => {
                for slot in slots {
                    assignment[slot.slot_index as usize] = (slot.slot_index as usize) % m;
                }
            }
            RoutingPolicy::Weighted => {
                let mut ring = Vec::new();
                for (b_idx, t) in self.targets.iter().enumerate() {
                    for _ in 0..t.weight {
                        ring.push(b_idx);
                    }
                }
                let perm = keyed_permutation(
                    BUCKET_ROUTE_CODED_DOMAIN,
                    schedule_key,
                    epoch,
                    0,
                    slots.len(),
                );
                for (rank, &slot_pos) in perm.iter().enumerate() {
                    assignment[slot_pos] = ring[rank % ring.len()];
                }
            }
            RoutingPolicy::KeyedSpread => {
                // Separate coded (data + RS parity) slots and decoy slots, balance each evenly across all M
                // buckets with keyed Fisher-Yates permutations so:
                // 1) No single bucket accumulates >= K coded shards when M >= 2 and K+P balanced.
                // 2) Losing any 1 bucket loses at most ceil((K+P)/M) coded shards deterministically!
                let coded_slots: Vec<usize> = slots
                    .iter()
                    .filter(|s| s.role.is_coded())
                    .map(|s| s.slot_index as usize)
                    .collect();
                let decoy_slots: Vec<usize> = slots
                    .iter()
                    .filter(|s| matches!(s.role, ShardRole::Decoy(_)))
                    .map(|s| s.slot_index as usize)
                    .collect();

                let coded_perm = keyed_permutation(
                    BUCKET_ROUTE_CODED_DOMAIN,
                    schedule_key,
                    epoch,
                    1,
                    coded_slots.len(),
                );
                let bucket_offset_coded =
                    keyed_permutation(BUCKET_ROUTE_CODED_DOMAIN, schedule_key, epoch, 2, m);
                for (rank, &idx_in_coded) in coded_perm.iter().enumerate() {
                    let slot_pos = coded_slots[idx_in_coded];
                    assignment[slot_pos] = bucket_offset_coded[rank % m];
                }

                let decoy_perm = keyed_permutation(
                    BUCKET_ROUTE_DECOY_DOMAIN,
                    schedule_key,
                    epoch,
                    3,
                    decoy_slots.len(),
                );
                let bucket_offset_decoy =
                    keyed_permutation(BUCKET_ROUTE_DECOY_DOMAIN, schedule_key, epoch, 4, m);
                for (rank, &idx_in_decoy) in decoy_perm.iter().enumerate() {
                    let slot_pos = decoy_slots[idx_in_decoy];
                    assignment[slot_pos] = bucket_offset_decoy[rank % m];
                }
            }
        }
        assignment
    }

    /// Fetch the highest authenticated `.idex` across primary and all mirror buckets.
    ///
    /// If the primary cloud bucket is completely offline, seamlessly fails over to any healthy mirror!
    pub async fn fetch_latest_idex(
        &self,
        idex_key: &str,
        channel_root_key: &[u8; 32],
        channel_id: &str,
        if_none_match_primary: Option<&str>,
    ) -> Result<Option<FetchedIdex>> {
        self.fetch_latest_idex_with_policy(
            idex_key,
            channel_root_key,
            channel_id,
            if_none_match_primary,
            false,
        )
        .await
    }

    /// Fetch the highest `.idex` across primary and mirror buckets with explicit plaintext policy.
    pub async fn fetch_latest_idex_with_policy(
        &self,
        idex_key: &str,
        channel_root_key: &[u8; 32],
        channel_id: &str,
        if_none_match_primary: Option<&str>,
        allow_plaintext: bool,
    ) -> Result<Option<FetchedIdex>> {
        // Fast path for single bucket preserving 304 Not Modified optimization
        if self.targets.len() == 1 {
            let Some(obj) = self.targets[0]
                .s3
                .get_object_with_options(idex_key, None, if_none_match_primary)
                .await?
            else {
                return Ok(None);
            };
            let magic = peek_idex_magic(&obj.body)?;
            let doc =
                decode_idex_with_policy(&obj.body, channel_root_key, channel_id, allow_plaintext)?;
            return Ok(Some(FetchedIdex {
                bucket_index: 0,
                bucket_name: self.targets[0].name.clone(),
                etag: obj.etag,
                raw_bytes: obj.body,
                magic,
                document: doc,
            }));
        }

        let mut best: Option<FetchedIdex> = None;
        let mut reachable_mirrors = 0usize;
        let mut last_err: Option<anyhow::Error> = None;

        for (idx, target) in self.targets.iter().enumerate() {
            if idx != 0 && !target.mirror_idex {
                continue;
            }
            match target.s3.get_object(idex_key).await {
                Ok(Some(obj)) => {
                    reachable_mirrors += 1;
                    if let (Ok(magic), Ok(doc)) = (
                        peek_idex_magic(&obj.body),
                        decode_idex_with_policy(
                            &obj.body,
                            channel_root_key,
                            channel_id,
                            allow_plaintext,
                        ),
                    ) {
                        let is_newer = best
                            .as_ref()
                            .is_none_or(|cur| doc.current.epoch > cur.document.current.epoch);
                        if is_newer {
                            best = Some(FetchedIdex {
                                bucket_index: idx,
                                bucket_name: target.name.clone(),
                                etag: obj.etag,
                                raw_bytes: obj.body,
                                magic,
                                document: doc,
                            });
                        }
                    }
                }
                Ok(None) => {
                    reachable_mirrors += 1;
                }
                Err(e) => {
                    tracing::warn!(bucket = %target.name, error = %e, "mirror .idex fetch failed (continuing failover)");
                    last_err = Some(e);
                }
            }
        }

        if best.is_none() && reachable_mirrors == 0 {
            if let Some(e) = last_err {
                return Err(e);
            }
            bail!("no reachable S3 bucket for .idex lookup");
        }
        Ok(best)
    }

    /// Atomically commit `.idex` to the primary bucket via CAS (`If-Match`/`If-None-Match`),
    /// then best-effort replicate to all configured mirror buckets for multi-cloud failover.
    pub async fn commit_idex_atomic(
        &self,
        idex_key: &str,
        encoded_idex: Vec<u8>,
        cas_condition: PutCondition,
    ) -> Result<(PutOutcomeStatus, String, usize)> {
        let empty = BTreeMap::new();
        let primary_res = self.targets[0]
            .s3
            .put_object(
                idex_key,
                encoded_idex.clone(),
                "application/octet-stream",
                cas_condition,
                &empty,
            )
            .await?;

        if primary_res.status == PutOutcomeStatus::PreconditionFailed {
            return Ok((PutOutcomeStatus::PreconditionFailed, String::new(), 0));
        }

        let mut mirrors_written = 1usize;
        for target in self.targets.iter().skip(1) {
            if !target.mirror_idex {
                continue;
            }
            match target
                .s3
                .put_object(
                    idex_key,
                    encoded_idex.clone(),
                    "application/octet-stream",
                    PutCondition::None,
                    &empty,
                )
                .await
            {
                Ok(res) if res.status == PutOutcomeStatus::CreatedOrUpdated => {
                    mirrors_written += 1;
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(bucket = %target.name, error = %e, "failed to mirror .idex to secondary bucket");
                }
            }
        }

        Ok((
            PutOutcomeStatus::CreatedOrUpdated,
            primary_res.etag,
            mirrors_written,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::Codebook;
    use crate::s3_client::S3Config;
    use crate::shard::{ShardGeometry, derive_epoch_schedule_key, plan_epoch_slots};

    fn dummy_target(name: &str, weight: u32) -> BucketTarget {
        let s3 = S3Client::new(S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            bucket: name.into(),
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            force_path_style: true,
            multipart_threshold: 5 * 1024 * 1024,
            multipart_part_size: 5 * 1024 * 1024,
        })
        .unwrap();
        BucketTarget {
            name: name.into(),
            s3,
            weight,
            mirror_idex: true,
        }
    }

    #[test]
    fn keyed_spread_guarantees_balanced_coded_shards_across_3_clouds() {
        let router = BucketRouter::new(
            vec![
                dummy_target("aws-s3", 1),
                dummy_target("cf-r2", 1),
                dummy_target("minio-eu", 1),
            ],
            RoutingPolicy::KeyedSpread,
        )
        .unwrap();

        let geom = ShardGeometry {
            real_shards: 8,
            rs_parity_shards: 4,
            decoy_shards: 4,
            stripe_size: 64,
            min_shard_quantum: 512,
        };
        let cb = Codebook::builtin();

        for epoch in 1..=20u64 {
            let sched = derive_epoch_schedule_key(
                &[0x12; 32],
                "multi-cloud",
                epoch,
                &[epoch as u8; 16],
                &[0x99; 16],
            );
            let slots = plan_epoch_slots(geom, &cb, &sched, "ns", epoch).unwrap();
            let routes = router.route_slots(&sched, epoch, &slots);

            let mut coded_per_bucket = [0usize; 3];
            let mut decoy_per_bucket = [0usize; 3];
            for slot in &slots {
                let b = routes[slot.slot_index as usize];
                if slot.role.is_coded() {
                    coded_per_bucket[b] += 1;
                } else {
                    decoy_per_bucket[b] += 1;
                }
            }
            // Deterministic guarantee: EXACTLY 4 coded shards per cloud bucket (< K=8 and == P=4)!
            assert_eq!(coded_per_bucket, [4, 4, 4]);
            assert_eq!(decoy_per_bucket.iter().sum::<usize>(), 4);
        }
    }
}

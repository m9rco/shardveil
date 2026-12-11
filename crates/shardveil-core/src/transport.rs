//! High-level `ShardVeilChannel` orchestrating the complete covert E2E pipeline over single or
//! multi-bucket S3 storage:
//!
//! Send Pipeline:
//! `Plaintext -> U5SV1 Double-AEAD -> AONT -> Stripe Interleaving + Optional Reed-Solomon GF(2^8)`
//! `+ Decoy Shards (N-1) -> Hybrid Codebook Wrapping -> Multi-Bucket Horizontal Routing`
//! `-> Paced Shuffled S3 PUTs -> Settle Jitter -> 5-Magic .idex CAS Commit (+ Mirror Replication)`
//!
//! Receive Pipeline:
//! `Fetch Latest Authenticated .idex (with Failover Across Mirrors) -> Derive Schedule & Bucket Routes`
//! `-> Paced Shuffled Multi-Bucket S3 GETs -> Unwrap Codebook & Verify Decoys`
//! `-> Optional Reed-Solomon Erasure Reconstruction -> De-interleave Stripes -> Invert AONT -> Open U5SV1`

use crate::aont::{aont_decode, aont_encode};
use crate::codebook::Codebook;
use crate::identity::{IdentityKeyPair, PublicIdentity, derive_channel_root_key};
use crate::idex::{
    EpochCommit, IdexDocument, IdexExtensionTlv, IdexMagic, encode_idex_with_encryption,
    idex_object_key,
};
use crate::mode::EncryptionMode;
use crate::pacing::{PacingConfig, PacingProfile, run_paced_batch};
use crate::routing::BucketRouter;
use crate::s3_client::{PutCondition, PutOutcomeStatus, S3Client};
use crate::shard::{
    ShardGeometry, build_shard_batch_with_encryption, derive_epoch_schedule_key, plan_epoch_slots,
    recover_aont_package_with_encryption,
};
use crate::u5sv1::{
    MessageKind, PlainMessage, SealOptions, open_plaintext_u5sv1, open_u5sv1, seal_plaintext_u5sv1,
    seal_u5sv1,
};
use anyhow::{Result, bail, ensure};
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;

const MAX_CAS_RETRIES: usize = 8;

/// Configuration for a bidirectional or directional ShardVeil channel over S3.
#[derive(Clone)]
pub struct ChannelOptions {
    /// Logical channel identifier (bound into all KDFs and AEAD AADs).
    pub channel_id: String,
    /// S3 object namespace prefix (e.g. `"prod/eu-1"` or `""`).
    pub namespace: String,
    /// Optional Pre-Shared Key for hybrid post-quantum hardening.
    pub psk: Option<Vec<u8>>,
    /// Shard geometry (default: `1+0+0` direct single-object; customizable up to `8+4+4` RS covert sharding).
    pub geometry: ShardGeometry,
    /// Payload & `.idex` encryption mode (`U5sv1` E2E encrypted by default; `None` opt-in for private-ACL buckets).
    pub encryption: EncryptionMode,
    /// Hybrid assembly codebook (default: built-in dictionary).
    pub codebook: Arc<Codebook>,
    /// Target `.idex` magic header (`None` = preserve existing bucket magic or default `SV5MP`).
    pub idex_magic: Option<IdexMagic>,
    /// Concurrency & jittered latency pacing configuration.
    pub pacing: PacingConfig,
    /// Automatically delete obsolete shard epochs outside the `.idex` history ring.
    pub prune_old_epochs: bool,
}

impl ChannelOptions {
    pub fn new(channel_id: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            channel_id: channel_id.into(),
            namespace: namespace.into(),
            psk: None,
            geometry: ShardGeometry::default(),
            encryption: EncryptionMode::default(),
            codebook: Arc::new(Codebook::builtin()),
            idex_magic: None,
            pacing: PacingProfile::Performance.into_config(),
            prune_old_epochs: true,
        }
    }
}

/// Telemetry returned after a successful `send` commit.
#[derive(Debug, Clone)]
pub struct SendReceipt {
    pub epoch: u64,
    pub generation: u64,
    pub envelope_id: [u8; 16],
    pub idex_magic: IdexMagic,
    pub idex_etag: String,
    pub encryption: EncryptionMode,
    pub total_shards_sent: usize,
    pub real_shards: u16,
    pub rs_parity_shards: u16,
    pub decoy_shards: u16,
    pub buckets_used: usize,
    pub idex_mirrors_written: usize,
    pub per_shard_bytes: usize,
    pub elapsed_ms: u128,
    pub cas_retries: usize,
}

/// Snapshot metadata returned by `inspect_idex`.
#[derive(Debug, Clone)]
pub struct IdexInspection {
    pub s3_key: String,
    pub bucket_name: String,
    pub etag: String,
    pub raw_bytes_len: usize,
    pub magic: IdexMagic,
    pub document: IdexDocument,
}

/// A received, verified message plus its `.idex` commit & RS recovery context.
#[derive(Debug, Clone)]
pub struct ReceivedEnvelope {
    pub epoch: u64,
    pub magic: IdexMagic,
    pub encryption: EncryptionMode,
    pub message: PlainMessage,
    pub shards_fetched: usize,
    pub decoys_verified: usize,
    pub rs_reconstructed: usize,
    pub missing_or_corrupt: usize,
}

pub struct ShardVeilChannel {
    router: BucketRouter,
    local: IdentityKeyPair,
    peer: PublicIdentity,
    channel_root_key: [u8; 32],
    opts: ChannelOptions,
}

impl ShardVeilChannel {
    /// Construct a single-bucket ShardVeil channel.
    pub fn new(
        s3: S3Client,
        local: IdentityKeyPair,
        peer: PublicIdentity,
        opts: ChannelOptions,
    ) -> Result<Self> {
        Self::new_multi_bucket(BucketRouter::single(s3), local, peer, opts)
    }

    /// Construct a multi-bucket ShardVeil channel routing shards horizontally across `1..M` S3 buckets.
    pub fn new_multi_bucket(
        router: BucketRouter,
        local: IdentityKeyPair,
        peer: PublicIdentity,
        opts: ChannelOptions,
    ) -> Result<Self> {
        opts.geometry.validate()?;
        let channel_root_key =
            derive_channel_root_key(&local, &peer, &opts.channel_id, opts.psk.as_deref())?;
        Ok(Self {
            router,
            local,
            peer,
            channel_root_key,
            opts,
        })
    }

    pub fn s3(&self) -> &S3Client {
        self.router.primary()
    }

    pub fn router(&self) -> &BucketRouter {
        &self.router
    }

    pub fn options(&self) -> &ChannelOptions {
        &self.opts
    }

    pub fn idex_key(&self) -> String {
        idex_object_key(&self.opts.namespace)
    }

    /// Inspect and authenticate the latest `.idex` pointer across primary & mirror buckets.
    pub async fn inspect_idex(&self) -> Result<Option<IdexInspection>> {
        let key = self.idex_key();
        let allow_plaintext = !self.opts.encryption.is_encrypted();
        let Some(fetched) = self
            .router
            .fetch_latest_idex_with_policy(
                &key,
                &self.channel_root_key,
                &self.opts.channel_id,
                None,
                allow_plaintext,
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(IdexInspection {
            s3_key: key,
            bucket_name: fetched.bucket_name,
            etag: fetched.etag,
            raw_bytes_len: fetched.raw_bytes.len(),
            magic: fetched.magic,
            document: fetched.document,
        }))
    }

    /// Send a payload over single or multi-bucket S3 storage using the configured sharding and encryption mode.
    pub async fn send(
        &self,
        kind: MessageKind,
        plaintext: &[u8],
        extensions: Vec<IdexExtensionTlv>,
    ) -> Result<SendReceipt> {
        let started = Instant::now();
        let idex_key = self.idex_key();
        let encryption = self.opts.encryption;
        let allow_plaintext = !encryption.is_encrypted();

        for cas_attempt in 0..MAX_CAS_RETRIES {
            // 1. Read existing `.idex` snapshot from primary (or mirrors) for epoch, CAS ETag, and magic compatibility.
            let prev_fetched = self
                .router
                .fetch_latest_idex_with_policy(
                    &idex_key,
                    &self.channel_root_key,
                    &self.opts.channel_id,
                    None,
                    allow_plaintext,
                )
                .await?;
            let (prev_doc, prev_raw, cas_condition, next_epoch, target_magic) =
                if let Some(prev) = prev_fetched {
                    let magic = self.opts.idex_magic.unwrap_or(prev.magic);
                    let ep = prev.document.current.epoch + 1;
                    let cond = if prev.bucket_index == 0 {
                        PutCondition::IfMatch(prev.etag)
                    } else {
                        PutCondition::None
                    };
                    (Some(prev.document), Some(prev.raw_bytes), cond, ep, magic)
                } else {
                    let magic = self.opts.idex_magic.unwrap_or(IdexMagic::Sv5mp);
                    (None, None, PutCondition::IfNoneMatchStar, 1, magic)
                };

            // 2-3. Envelope + AONT (encrypted U5SV1 by default, or zero-crypto plaintext frame for private buckets).
            let mut seal_opts =
                SealOptions::new(&self.opts.channel_id, next_epoch, next_epoch, kind);
            seal_opts.psk = self.opts.psk.as_deref();
            let (package_bytes, envelope_id) = if encryption.is_encrypted() {
                let (u5sv1_envelope, env_id) =
                    seal_u5sv1(&self.local, &self.peer, plaintext, &seal_opts)?;
                let aont_pkg = aont_encode(&u5sv1_envelope)?;
                (aont_pkg, env_id)
            } else {
                seal_plaintext_u5sv1(&self.local, plaintext, &seal_opts)?
            };

            // 4. Derive epoch schedule key & build shards (`1+0+0` unsharded up to `8+4+4` RS covert).
            let mut mix_salt = [0u8; 16];
            OsRng.fill_bytes(&mut mix_salt);
            let schedule_key = derive_epoch_schedule_key(
                &self.channel_root_key,
                &self.opts.channel_id,
                next_epoch,
                &envelope_id,
                &mix_salt,
            );

            let batch = build_shard_batch_with_encryption(
                &package_bytes,
                self.opts.geometry,
                &self.opts.codebook,
                &schedule_key,
                &self.opts.namespace,
                next_epoch,
                encryption,
            )?;
            let planned_slots = plan_epoch_slots(
                self.opts.geometry,
                &self.opts.codebook,
                &schedule_key,
                &self.opts.namespace,
                next_epoch,
            )?;
            let routes = self
                .router
                .route_slots(&schedule_key, next_epoch, &planned_slots);

            let total_shards_sent = batch.shards.len();
            let per_shard_bytes = batch.per_shard_wrapped_len;
            let shard_root_hash = batch.shard_root_hash;

            // 5. Upload all N-1 shards across routed buckets with shuffled order & controlled pacing.
            let router_ref = &self.router;
            let routed_work: Vec<_> = batch
                .shards
                .into_iter()
                .map(|shard| {
                    let b_idx = routes[shard.slot_index as usize];
                    (b_idx, shard)
                })
                .collect();

            run_paced_batch(
                routed_work,
                &self.opts.pacing,
                |(b_idx, shard)| async move {
                    let target = &router_ref.targets()[b_idx];
                    let empty_meta = BTreeMap::new();
                    let outcome = target
                        .s3
                        .put_object(
                            &shard.s3_key,
                            shard.bytes,
                            &shard.content_type,
                            PutCondition::None,
                            &empty_meta,
                        )
                        .await?;
                    ensure!(
                        outcome.status == PutOutcomeStatus::CreatedOrUpdated,
                        "unexpected precondition failure uploading shard {} to bucket {}",
                        shard.s3_key,
                        target.name
                    );
                    Ok(())
                },
            )
            .await?;

            // 6. Pre-commit settle jitter to decouple shard burst timing from `.idex` publish.
            let settle = self.opts.pacing.sample_commit_settle();
            if !settle.is_zero() {
                tokio::time::sleep(settle).await;
            }

            // 7. Build & atomically publish `.idex` pointer via S3 conditional CAS (+ mirrors).
            let commit = EpochCommit {
                epoch: next_epoch,
                committed_at_ms: chrono::Utc::now().timestamp_millis().max(0) as u64,
                envelope_id,
                mix_salt,
                aont_len: package_bytes.len(),
                geometry: self.opts.geometry,
                codebook_id: self.opts.codebook.id(),
                shard_root_hash,
                encryption,
            };

            let next_doc = match (&prev_doc, &prev_raw) {
                (Some(pdoc), Some(praw)) => {
                    IdexDocument::advance(pdoc, praw, target_magic, commit, extensions.clone())?
                }
                _ => {
                    let mut g = IdexDocument::genesis(target_magic, commit);
                    if target_magic.supports_tlv_extensions() {
                        g.extensions = extensions.clone();
                    }
                    g
                }
            };

            let encoded_idex = encode_idex_with_encryption(
                &next_doc,
                &self.channel_root_key,
                &self.opts.channel_id,
                encryption,
            )?;
            let (status, etag, idex_mirrors_written) = self
                .router
                .commit_idex_atomic(&idex_key, encoded_idex, cas_condition)
                .await?;

            if status == PutOutcomeStatus::PreconditionFailed {
                // Concurrent writer won CAS race: prune tentative shards across their routed buckets and retry!
                let mut per_bucket_keys: HashMap<usize, Vec<String>> = HashMap::new();
                for slot in &planned_slots {
                    let b_idx = routes[slot.slot_index as usize];
                    per_bucket_keys
                        .entry(b_idx)
                        .or_default()
                        .push(slot.s3_key.clone());
                }
                for (b_idx, keys) in per_bucket_keys {
                    let _ = self.router.targets()[b_idx].s3.delete_objects(&keys).await;
                }
                let backoff = self.opts.pacing.sample_retry_backoff(cas_attempt);
                tokio::time::sleep(backoff).await;
                continue;
            }

            // Optional hygiene: prune shards evicted from the sliding history ring across all buckets.
            if self.opts.prune_old_epochs
                && let Some(pdoc) = &prev_doc
            {
                let retained_min = next_doc
                    .history
                    .first()
                    .map(|c| c.epoch)
                    .unwrap_or(next_doc.current.epoch);
                let mut per_bucket_prune: HashMap<usize, Vec<String>> = HashMap::new();
                for old in pdoc
                    .history
                    .iter()
                    .chain(std::iter::once(&pdoc.current))
                    .filter(|c| c.epoch < retained_min)
                {
                    let old_sched = derive_epoch_schedule_key(
                        &self.channel_root_key,
                        &self.opts.channel_id,
                        old.epoch,
                        &old.envelope_id,
                        &old.mix_salt,
                    );
                    if let Ok(slots) = plan_epoch_slots(
                        old.geometry,
                        &self.opts.codebook,
                        &old_sched,
                        &self.opts.namespace,
                        old.epoch,
                    ) {
                        let old_routes = self.router.route_slots(&old_sched, old.epoch, &slots);
                        for slot in slots {
                            let b_idx = old_routes[slot.slot_index as usize];
                            per_bucket_prune.entry(b_idx).or_default().push(slot.s3_key);
                        }
                    }
                }
                for (b_idx, keys) in per_bucket_prune {
                    let s3 = &self.router.targets()[b_idx].s3;
                    if let Err(e) = s3.delete_objects(&keys).await {
                        tracing::warn!(
                            bucket = %self.router.targets()[b_idx].name,
                            error = %e,
                            "batch DeleteObjects prune failed; falling back to per-object DeleteObject"
                        );
                        for key in &keys {
                            let _ = s3.delete_object(key).await;
                        }
                    }
                }
            }

            return Ok(SendReceipt {
                epoch: next_epoch,
                generation: next_doc.generation,
                envelope_id,
                idex_magic: target_magic,
                idex_etag: etag,
                encryption,
                total_shards_sent,
                real_shards: self.opts.geometry.real_shards,
                rs_parity_shards: self.opts.geometry.rs_parity_shards,
                decoy_shards: self.opts.geometry.decoy_shards,
                buckets_used: self.router.bucket_count(),
                idex_mirrors_written,
                per_shard_bytes,
                elapsed_ms: started.elapsed().as_millis(),
                cas_retries: cas_attempt,
            });
        }

        bail!("failed to commit .idex atomically after {MAX_CAS_RETRIES} CAS retries")
    }

    /// Receive all unread commits newer than `after_epoch` (with mirror `.idex` failover).
    pub async fn receive_since(
        &self,
        after_epoch: u64,
        last_etag: Option<&str>,
    ) -> Result<(Vec<ReceivedEnvelope>, u64, Option<String>, Option<Vec<u8>>)> {
        let idex_key = self.idex_key();
        let allow_plaintext = !self.opts.encryption.is_encrypted();
        let Some(fetched) = self
            .router
            .fetch_latest_idex_with_policy(
                &idex_key,
                &self.channel_root_key,
                &self.opts.channel_id,
                last_etag,
                allow_plaintext,
            )
            .await?
        else {
            return Ok((Vec::new(), after_epoch, last_etag.map(String::from), None));
        };

        let pending = fetched.document.commits_after(after_epoch);
        if pending.is_empty() {
            return Ok((
                Vec::new(),
                after_epoch,
                Some(fetched.etag),
                Some(fetched.raw_bytes),
            ));
        }

        let mut received = Vec::with_capacity(pending.len());
        let mut highest = after_epoch;

        for commit in pending {
            let env = self.fetch_and_open_commit(commit, fetched.magic).await?;
            highest = highest.max(commit.epoch);
            received.push(env);
        }

        Ok((
            received,
            highest,
            Some(fetched.etag),
            Some(fetched.raw_bytes),
        ))
    }

    /// Fetch shards across routed buckets for an `EpochCommit`, run optional Reed-Solomon erasure
    /// recovery, invert AONT, and verify/open U5SV1 double-layer AEAD.
    pub async fn fetch_and_open_commit(
        &self,
        commit: &EpochCommit,
        magic: IdexMagic,
    ) -> Result<ReceivedEnvelope> {
        ensure!(
            commit.codebook_id == self.opts.codebook.id(),
            "codebook mismatch: commit uses {}, local codebook is {}",
            hex::encode(commit.codebook_id),
            self.opts.codebook.id_hex()
        );
        if !commit.encryption.is_encrypted() && self.opts.encryption.is_encrypted() {
            bail!(
                "refusing unencrypted commit (epoch {}) on an encrypted channel; opt in with --encryption none / --no-encrypt only on private buckets",
                commit.epoch
            );
        }

        let schedule_key = derive_epoch_schedule_key(
            &self.channel_root_key,
            &self.opts.channel_id,
            commit.epoch,
            &commit.envelope_id,
            &commit.mix_salt,
        );

        let all_slots = plan_epoch_slots(
            commit.geometry,
            &self.opts.codebook,
            &schedule_key,
            &self.opts.namespace,
            commit.epoch,
        )?;
        let routes = self
            .router
            .route_slots(&schedule_key, commit.epoch, &all_slots);

        let fetch_list: Vec<_> = if self.opts.pacing.fetch_decoys {
            all_slots
        } else {
            all_slots.into_iter().filter(|s| !s.is_decoy).collect()
        };

        let rs_enabled = commit.geometry.rs_parity_shards > 0;
        let router_ref = &self.router;

        let work: Vec<_> = fetch_list
            .into_iter()
            .map(|slot| {
                let b_idx = routes[slot.slot_index as usize];
                (b_idx, slot)
            })
            .collect();

        // In RS mode, individual bucket/object failures become `None` erasures rather than aborting!
        let fetched_results =
            run_paced_batch(work, &self.opts.pacing, |(b_idx, slot)| async move {
                let target = &router_ref.targets()[b_idx];
                match target.s3.get_object(&slot.s3_key).await {
                    Ok(Some(obj)) => Ok(Some((slot.slot_index, obj.body))),
                    Ok(None) if rs_enabled => {
                        tracing::warn!(
                            bucket = %target.name,
                            slot = slot.slot_index,
                            "shard missing on S3; deferring to Reed-Solomon reconstruction"
                        );
                        Ok(None)
                    }
                    Ok(None) => {
                        bail!(
                            "missing S3 shard object '{}' in bucket '{}'",
                            slot.s3_key,
                            target.name
                        )
                    }
                    Err(e) if rs_enabled => {
                        tracing::warn!(
                            bucket = %target.name,
                            slot = slot.slot_index,
                            error = %e,
                            "S3 bucket unreachable; deferring to Reed-Solomon reconstruction"
                        );
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            })
            .await?;

        let mut downloaded: HashMap<u16, Vec<u8>> = HashMap::with_capacity(fetched_results.len());
        for (slot_idx, bytes) in fetched_results.into_iter().flatten() {
            downloaded.insert(slot_idx, bytes);
        }
        let shards_fetched = downloaded.len();

        let expected_root = if (self.opts.pacing.fetch_decoys || commit.geometry.decoy_shards == 0)
            && !rs_enabled
        {
            Some(commit.shard_root_hash)
        } else {
            None
        };

        let (package_bytes, stats) = recover_aont_package_with_encryption(
            &downloaded,
            commit.aont_len,
            commit.geometry,
            &self.opts.codebook,
            &schedule_key,
            commit.epoch,
            expected_root,
            commit.encryption,
        )?;

        let message = if commit.encryption.is_encrypted() {
            let u5sv1_envelope = aont_decode(&package_bytes)?;
            open_u5sv1(
                &self.local,
                &self.peer,
                &self.opts.channel_id,
                self.opts.psk.as_deref(),
                &u5sv1_envelope,
            )?
        } else {
            open_plaintext_u5sv1(&self.peer, &package_bytes)?
        };

        ensure!(
            message.epoch == commit.epoch && message.envelope_id == commit.envelope_id,
            "U5SV1 envelope metadata does not match .idex commit descriptor"
        );

        Ok(ReceivedEnvelope {
            epoch: commit.epoch,
            magic,
            encryption: commit.encryption,
            message,
            shards_fetched,
            decoys_verified: stats.decoys_verified,
            rs_reconstructed: stats.rs_reconstructed_data_shards,
            missing_or_corrupt: stats.missing_or_corrupt_coded,
        })
    }
}

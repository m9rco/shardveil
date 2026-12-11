//! High-level `ShardVeilChannel` orchestrating the complete covert E2E pipeline over S3:
//!
//! Send Pipeline:
//! `Plaintext -> U5SV1 Double-AEAD -> AONT -> Stripe Interleaving (8 real + 4 decoy = N-1 shards)`
//! `-> Hybrid Codebook Wrapping -> Paced Shuffled S3 PUTs -> Settle Jitter -> 5-Magic .idex CAS Commit`
//!
//! Receive Pipeline:
//! `Fetch .idex (any of 5 magic headers) -> Verify Rollback Chain -> Derive Schedule Key`
//! `-> Paced Shuffled S3 GETs (with optional full decoy cover reads) -> Unwrap Codebook & Verify Decoys`
//! `-> De-interleave Stripes -> Invert AONT -> Verify & Open U5SV1 Double-AEAD + Ed25519 Signature`

use crate::aont::{aont_decode, aont_encode};
use crate::codebook::Codebook;
use crate::identity::{IdentityKeyPair, PublicIdentity, derive_channel_root_key};
use crate::idex::{
    EpochCommit, IdexDocument, IdexExtensionTlv, IdexMagic, decode_idex, encode_idex,
    idex_object_key, peek_idex_magic,
};
use crate::pacing::{PacingConfig, run_paced_batch};
use crate::s3_client::{PutCondition, PutOutcomeStatus, S3Client};
use crate::shard::{
    ShardGeometry, build_shard_batch, derive_epoch_schedule_key, plan_epoch_slots,
    recover_aont_package,
};
use crate::u5sv1::{MessageKind, PlainMessage, SealOptions, open_u5sv1, seal_u5sv1};
use anyhow::{Result, bail, ensure};
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;

const MAX_CAS_RETRIES: usize = 8;

/// Configuration for a bidirectional or directional ShardVeil channel over an S3 bucket.
#[derive(Clone)]
pub struct ChannelOptions {
    /// Logical channel identifier (bound into all KDFs and AEAD AADs).
    pub channel_id: String,
    /// S3 object namespace prefix (e.g. `"prod/eu-1"` or `""`).
    pub namespace: String,
    /// Optional Pre-Shared Key for hybrid post-quantum hardening.
    pub psk: Option<Vec<u8>>,
    /// Shard geometry (default: 8 real + 4 decoy = 12 = `N - 1` shards, `stripe_size = 64`).
    pub geometry: ShardGeometry,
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
            codebook: Arc::new(Codebook::builtin()),
            idex_magic: None,
            pacing: PacingConfig::default(),
            prune_old_epochs: false,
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
    pub total_shards_sent: usize,
    pub real_shards: u16,
    pub decoy_shards: u16,
    pub per_shard_bytes: usize,
    pub elapsed_ms: u128,
    pub cas_retries: usize,
}

/// Snapshot metadata returned by `inspect_idex`.
#[derive(Debug, Clone)]
pub struct IdexInspection {
    pub s3_key: String,
    pub etag: String,
    pub raw_bytes_len: usize,
    pub magic: IdexMagic,
    pub document: IdexDocument,
}

/// A received, verified, decrypted message plus its `.idex` commit context.
#[derive(Debug, Clone)]
pub struct ReceivedEnvelope {
    pub epoch: u64,
    pub magic: IdexMagic,
    pub message: PlainMessage,
    pub shards_fetched: usize,
    pub decoys_verified: usize,
}

pub struct ShardVeilChannel {
    s3: S3Client,
    local: IdentityKeyPair,
    peer: PublicIdentity,
    channel_root_key: [u8; 32],
    opts: ChannelOptions,
}

impl ShardVeilChannel {
    pub fn new(
        s3: S3Client,
        local: IdentityKeyPair,
        peer: PublicIdentity,
        opts: ChannelOptions,
    ) -> Result<Self> {
        opts.geometry.validate()?;
        let channel_root_key =
            derive_channel_root_key(&local, &peer, &opts.channel_id, opts.psk.as_deref())?;
        Ok(Self {
            s3,
            local,
            peer,
            channel_root_key,
            opts,
        })
    }

    pub fn s3(&self) -> &S3Client {
        &self.s3
    }

    pub fn options(&self) -> &ChannelOptions {
        &self.opts
    }

    pub fn idex_key(&self) -> String {
        idex_object_key(&self.opts.namespace)
    }

    /// Inspect and authenticate the current `.idex` pointer on S3 (returns `None` if genesis not yet created).
    pub async fn inspect_idex(&self) -> Result<Option<IdexInspection>> {
        let key = self.idex_key();
        let Some(obj) = self.s3.get_object(&key).await? else {
            return Ok(None);
        };
        let magic = peek_idex_magic(&obj.body)?;
        let document = decode_idex(&obj.body, &self.channel_root_key, &self.opts.channel_id)?;
        Ok(Some(IdexInspection {
            s3_key: key,
            etag: obj.etag,
            raw_bytes_len: obj.body.len(),
            magic,
            document,
        }))
    }

    /// Send an end-to-end encrypted payload over S3 with full U5SV1 + AONT + Codebook +
    /// 8-real/4-decoy `(N-1)` shards + paced upload + lock-free `.idex` CAS atomic commit.
    pub async fn send(
        &self,
        kind: MessageKind,
        plaintext: &[u8],
        extensions: Vec<IdexExtensionTlv>,
    ) -> Result<SendReceipt> {
        let started = Instant::now();
        let idex_key = self.idex_key();

        for cas_attempt in 0..MAX_CAS_RETRIES {
            // 1. Read existing `.idex` snapshot (if any) to determine next epoch, CAS ETag, and magic compatibility.
            let prev_obj = self.s3.get_object(&idex_key).await?;
            let (prev_doc, prev_raw, cas_condition, next_epoch, target_magic) = if let Some(obj) =
                prev_obj
            {
                let doc = decode_idex(&obj.body, &self.channel_root_key, &self.opts.channel_id)?;
                let magic = self.opts.idex_magic.unwrap_or(doc.magic);
                let ep = doc.current.epoch + 1;
                (
                    Some(doc),
                    Some(obj.body),
                    PutCondition::IfMatch(obj.etag),
                    ep,
                    magic,
                )
            } else {
                let magic = self.opts.idex_magic.unwrap_or(IdexMagic::Sv5mp);
                (None, None, PutCondition::IfNoneMatchStar, 1, magic)
            };

            // 2. Inner Double-Layer AEAD (U5SV1: AES-256-GCM inside ChaCha20-Poly1305 + Ed25519 sig).
            let mut seal_opts =
                SealOptions::new(&self.opts.channel_id, next_epoch, next_epoch, kind);
            seal_opts.psk = self.opts.psk.as_deref();
            let (u5sv1_envelope, envelope_id) =
                seal_u5sv1(&self.local, &self.peer, plaintext, &seal_opts)?;

            // 3. All-or-Nothing Transform (AONT): prevents MITM partial-capture recovery.
            let aont_pkg = aont_encode(&u5sv1_envelope)?;

            // 4. Derive epoch schedule key & build fixed N-1 shards (default 8 real + 4 decoy = 12).
            let mut mix_salt = [0u8; 16];
            OsRng.fill_bytes(&mut mix_salt);
            let schedule_key = derive_epoch_schedule_key(
                &self.channel_root_key,
                &self.opts.channel_id,
                next_epoch,
                &envelope_id,
                &mix_salt,
            );

            let batch = build_shard_batch(
                &aont_pkg,
                self.opts.geometry,
                &self.opts.codebook,
                &schedule_key,
                &self.opts.namespace,
                next_epoch,
            )?;
            let total_shards_sent = batch.shards.len();
            let per_shard_bytes = batch.per_shard_wrapped_len;
            let shard_root_hash = batch.shard_root_hash;

            // 5. Upload all N-1 shards concurrently with shuffled order & controlled pacing.
            let s3_ref = &self.s3;
            run_paced_batch(batch.shards, &self.opts.pacing, |shard| async move {
                let empty_meta = BTreeMap::new();
                let outcome = s3_ref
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
                    "unexpected precondition failure uploading shard {}",
                    shard.s3_key
                );
                Ok(())
            })
            .await?;

            // 6. Pre-commit settle jitter to decouple shard burst timing from `.idex` publish.
            let settle = self.opts.pacing.sample_commit_settle();
            if !settle.is_zero() {
                tokio::time::sleep(settle).await;
            }

            // 7. Build & atomically publish `.idex` pointer via S3 conditional CAS (`If-Match` / `If-None-Match`).
            let commit = EpochCommit {
                epoch: next_epoch,
                committed_at_ms: chrono::Utc::now().timestamp_millis().max(0) as u64,
                envelope_id,
                mix_salt,
                aont_len: aont_pkg.len(),
                geometry: self.opts.geometry,
                codebook_id: self.opts.codebook.id(),
                shard_root_hash,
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

            let encoded_idex =
                encode_idex(&next_doc, &self.channel_root_key, &self.opts.channel_id)?;
            let put_res = self
                .s3
                .put_object(
                    &idex_key,
                    encoded_idex,
                    "application/octet-stream",
                    cas_condition,
                    &BTreeMap::new(),
                )
                .await?;

            if put_res.status == PutOutcomeStatus::PreconditionFailed {
                // Concurrent writer won the CAS race; clean up our tentative shards and retry smoothly!
                let stale_slots = plan_epoch_slots(
                    self.opts.geometry,
                    &self.opts.codebook,
                    &schedule_key,
                    &self.opts.namespace,
                    next_epoch,
                )?;
                let stale_keys: Vec<String> = stale_slots.into_iter().map(|s| s.s3_key).collect();
                let _ = self.s3.delete_objects(&stale_keys).await;
                let backoff = self.opts.pacing.sample_retry_backoff(cas_attempt);
                tokio::time::sleep(backoff).await;
                continue;
            }

            // Optional hygiene: prune shards evicted from the sliding history ring.
            if self.opts.prune_old_epochs
                && let Some(pdoc) = &prev_doc
            {
                let retained_min = next_doc
                    .history
                    .first()
                    .map(|c| c.epoch)
                    .unwrap_or(next_doc.current.epoch);
                let mut to_prune = Vec::new();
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
                        to_prune.extend(slots.into_iter().map(|s| s.s3_key));
                    }
                }
                if !to_prune.is_empty() {
                    let _ = self.s3.delete_objects(&to_prune).await;
                }
            }

            return Ok(SendReceipt {
                epoch: next_epoch,
                generation: next_doc.generation,
                envelope_id,
                idex_magic: target_magic,
                idex_etag: put_res.etag,
                total_shards_sent,
                real_shards: self.opts.geometry.real_shards,
                decoy_shards: self.opts.geometry.decoy_shards,
                per_shard_bytes,
                elapsed_ms: started.elapsed().as_millis(),
                cas_retries: cas_attempt,
            });
        }

        bail!("failed to commit .idex atomically after {MAX_CAS_RETRIES} CAS retries")
    }

    /// Receive all unread commits newer than `after_epoch` (using `.idex` ring window if present).
    ///
    /// Returns `(received_envelopes, new_highest_epoch, latest_idex_etag, latest_raw_idex)`.
    pub async fn receive_since(
        &self,
        after_epoch: u64,
        last_etag: Option<&str>,
    ) -> Result<(Vec<ReceivedEnvelope>, u64, Option<String>, Option<Vec<u8>>)> {
        let idex_key = self.idex_key();
        let Some(obj) = self
            .s3
            .get_object_with_options(&idex_key, None, last_etag)
            .await?
        else {
            return Ok((Vec::new(), after_epoch, last_etag.map(String::from), None));
        };

        let magic = peek_idex_magic(&obj.body)?;
        let doc = decode_idex(&obj.body, &self.channel_root_key, &self.opts.channel_id)?;
        let pending = doc.commits_after(after_epoch);
        if pending.is_empty() {
            return Ok((Vec::new(), after_epoch, Some(obj.etag), Some(obj.body)));
        }

        let mut received = Vec::with_capacity(pending.len());
        let mut highest = after_epoch;

        for commit in pending {
            let env = self.fetch_and_open_commit(commit, magic).await?;
            highest = highest.max(commit.epoch);
            received.push(env);
        }

        Ok((received, highest, Some(obj.etag), Some(obj.body)))
    }

    /// Fetch shards for a specific `EpochCommit`, verify codebook + decoys + AONT + U5SV1.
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

        let fetch_list: Vec<_> = if self.opts.pacing.fetch_decoys {
            all_slots
        } else {
            all_slots.into_iter().filter(|s| !s.is_decoy).collect()
        };

        let decoys_verified = fetch_list.iter().filter(|s| s.is_decoy).count();
        let shards_fetched = fetch_list.len();

        let s3_ref = &self.s3;
        let fetched_pairs = run_paced_batch(fetch_list, &self.opts.pacing, |slot| async move {
            let obj = s3_ref
                .get_object(&slot.s3_key)
                .await?
                .ok_or_else(|| anyhow::anyhow!("missing S3 shard object '{}'", slot.s3_key))?;
            Ok((slot.slot_index, obj.body))
        })
        .await?;

        let mut downloaded: HashMap<u16, Vec<u8>> = HashMap::with_capacity(fetched_pairs.len());
        for (slot_idx, bytes) in fetched_pairs {
            downloaded.insert(slot_idx, bytes);
        }

        let expected_root = if self.opts.pacing.fetch_decoys {
            Some(commit.shard_root_hash)
        } else {
            None
        };

        let aont_pkg = recover_aont_package(
            &downloaded,
            commit.aont_len,
            commit.geometry,
            &self.opts.codebook,
            &schedule_key,
            commit.epoch,
            expected_root,
        )?;

        let u5sv1_envelope = aont_decode(&aont_pkg)?;
        let message = open_u5sv1(
            &self.local,
            &self.peer,
            &self.opts.channel_id,
            self.opts.psk.as_deref(),
            &u5sv1_envelope,
        )?;

        ensure!(
            message.epoch == commit.epoch && message.envelope_id == commit.envelope_id,
            "U5SV1 envelope metadata does not match .idex commit descriptor"
        );

        Ok(ReceivedEnvelope {
            epoch: commit.epoch,
            magic,
            message,
            shards_fetched,
            decoys_verified,
        })
    }
}

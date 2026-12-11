//! Reusable library entry point for `shardveil-s3` zero-knowledge S3 HTTP server.

pub mod error;
pub mod handlers;
pub mod store;
pub mod xml;

use crate::handlers::{AppState, dispatch_s3};
use crate::store::S3Store;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::any;
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_S3_BODY_BYTES: usize = 128 * 1024 * 1024; // 128 MiB per single PUT/part

pub struct ServerBuilder {
    pub store: Arc<S3Store>,
    pub credentials: HashMap<String, String>,
    pub virtual_host_domain: Option<String>,
    pub allow_anonymous: bool,
}

impl ServerBuilder {
    pub fn build_router(self) -> Router {
        let state = AppState {
            store: self.store,
            credentials: Arc::new(self.credentials),
            virtual_host_domain: self.virtual_host_domain,
            allow_anonymous: self.allow_anonymous,
        };

        Router::new()
            .route("/", any(dispatch_s3))
            .route("/{*path}", any(dispatch_s3))
            .layer(DefaultBodyLimit::max(MAX_S3_BODY_BYTES))
            .with_state(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shardveil_core::codebook::Codebook;
    use shardveil_core::identity::IdentityKeyPair;
    use shardveil_core::idex::{EXT_TAG_MIGRATION_NOTE, IdexExtensionTlv, IdexMagic};
    use shardveil_core::pacing::PacingConfig;
    use shardveil_core::s3_client::{PutCondition, PutOutcomeStatus, S3Client, S3Config};
    use shardveil_core::shard::{ShardGeometry, derive_epoch_schedule_key, plan_epoch_slots};
    use shardveil_core::transport::{ChannelOptions, ShardVeilChannel};
    use shardveil_core::u5sv1::MessageKind;
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    async fn spawn_test_s3() -> (SocketAddr, Arc<S3Store>) {
        let store = Arc::new(S3Store::in_memory());
        let mut creds = HashMap::new();
        creds.insert("AKIA_TEST".to_string(), "SECRET_TEST_KEY".to_string());

        let router = ServerBuilder {
            store: Arc::clone(&store),
            credentials: creds,
            virtual_host_domain: None,
            allow_anonymous: false,
        }
        .build_router();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (addr, store)
    }

    fn make_client(addr: SocketAddr, bucket: &str) -> S3Client {
        S3Client::new(S3Config {
            endpoint: format!("http://{addr}"),
            bucket: bucket.to_string(),
            region: "us-east-1".to_string(),
            access_key: "AKIA_TEST".to_string(),
            secret_key: "SECRET_TEST_KEY".to_string(),
            force_path_style: true,
            multipart_threshold: 5 * 1024 * 1024,
            multipart_part_size: 5 * 1024 * 1024,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn full_s3_rest_api_compliance() {
        let (addr, _) = spawn_test_s3().await;
        let s3 = make_client(addr, "veil-bucket");

        // Bucket CRUD
        assert!(!s3.head_bucket().await.unwrap());
        s3.create_bucket().await.unwrap();
        assert!(s3.head_bucket().await.unwrap());
        assert_eq!(s3.list_buckets().await.unwrap(), vec!["veil-bucket"]);

        // PutObject + CAS If-None-Match & If-Match
        let mut meta = BTreeMap::new();
        meta.insert("role".to_string(), "atomic-pointer".to_string());
        let p1 = s3
            .put_object(
                "chan/.idex",
                b"v1-bytes".to_vec(),
                "application/octet-stream",
                PutCondition::IfNoneMatchStar,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(p1.status, PutOutcomeStatus::CreatedOrUpdated);

        // Second If-None-Match:* must fail with 412 PreconditionFailed
        let p_dup = s3
            .put_object(
                "chan/.idex",
                b"v2-clash".to_vec(),
                "application/octet-stream",
                PutCondition::IfNoneMatchStar,
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(p_dup.status, PutOutcomeStatus::PreconditionFailed);

        // Wrong If-Match ETag must fail
        let p_bad_cas = s3
            .put_object(
                "chan/.idex",
                b"v2-wrong".to_vec(),
                "application/octet-stream",
                PutCondition::IfMatch("\"0000\"".into()),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(p_bad_cas.status, PutOutcomeStatus::PreconditionFailed);

        // Correct If-Match ETag succeeds
        let p2 = s3
            .put_object(
                "chan/.idex",
                b"0123456789abcdef".to_vec(),
                "application/octet-stream",
                PutCondition::IfMatch(p1.etag.clone()),
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(p2.status, PutOutcomeStatus::CreatedOrUpdated);

        // HeadObject & Range GetObject & 304 If-None-Match
        let head = s3.head_object("chan/.idex").await.unwrap().unwrap();
        assert_eq!(head.content_length, 16);
        assert_eq!(
            head.metadata.get("role").map(String::as_str),
            Some("atomic-pointer")
        );

        let range = s3
            .get_object_with_options("chan/.idex", Some((4, 9)), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(range.body, b"456789");

        let not_mod = s3
            .get_object_with_options("chan/.idex", None, Some(&p2.etag))
            .await
            .unwrap();
        assert!(not_mod.is_none());

        // CopyObject + ListObjectsV2 + Batch DeleteObjects
        s3.copy_object("chan/.idex", "chan/copy.bin").await.unwrap();
        let list = s3
            .list_objects_v2(Some("chan/"), None, Some(10), None)
            .await
            .unwrap();
        assert_eq!(list.objects.len(), 2);

        // Multipart upload with small custom part size
        let mp_client = S3Client::new(S3Config {
            multipart_threshold: 4096,
            multipart_part_size: 2048,
            ..s3.config().clone()
        })
        .unwrap();
        let big_payload: Vec<u8> = (0..7000).map(|i| (i % 251) as u8).collect();
        let mp_etag = mp_client
            .put_object_multipart(
                "chan/multipart.bin",
                &big_payload,
                "application/octet-stream",
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        assert!(mp_etag.contains("-4\""));
        let downloaded = s3.get_object("chan/multipart.bin").await.unwrap().unwrap();
        assert_eq!(downloaded.body, big_payload);

        // Batch DeleteObjects & DeleteBucket
        let deleted = s3
            .delete_objects(&[
                "chan/.idex".into(),
                "chan/copy.bin".into(),
                "chan/multipart.bin".into(),
            ])
            .await
            .unwrap();
        assert_eq!(deleted, 3);
        s3.delete_bucket().await.unwrap();

        // Wrong secret key must be rejected by SigV4
        let bad_client = S3Client::new(S3Config {
            secret_key: "WRONG_SECRET".into(),
            ..s3.config().clone()
        })
        .unwrap();
        assert!(bad_client.list_buckets().await.is_err());
    }

    #[tokio::test]
    async fn full_shardveil_e2e_protocol_5_magics_8_real_4_decoy_and_mitm_defense() {
        let (addr, _) = spawn_test_s3().await;
        let s3 = make_client(addr, "covert-prod");
        s3.create_bucket().await.unwrap();

        let alice = IdentityKeyPair::from_master_seed([0xA1; 32]);
        let bob = IdentityKeyPair::from_master_seed([0xB2; 32]);

        let mut base_opts = ChannelOptions::new("alpha-ops", "edge/v2");
        base_opts.psk = Some(b"post-quantum-pre-shared-key".to_vec());
        base_opts.pacing = PacingConfig::instant();
        base_opts.geometry = ShardGeometry {
            real_shards: 8,
            rs_parity_shards: 0,
            decoy_shards: 4,
            stripe_size: 64,
            min_shard_quantum: 512,
        };

        // Smoothly walk through ALL FIVE 5-byte magic headers on the same live S3 bucket!
        let magics = [
            IdexMagic::Idex1,
            IdexMagic::U5sv1,
            IdexMagic::Idx5a,
            IdexMagic::Sv5mp,
            IdexMagic::U5s2c,
        ];

        let mut bob_cursor = 0u64;
        let mut bob_etag: Option<String> = None;

        for (idx, magic) in magics.into_iter().enumerate() {
            let mut tx_opts = base_opts.clone();
            tx_opts.idex_magic = Some(magic);
            let alice_ch =
                ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), tx_opts).unwrap();
            let bob_ch =
                ShardVeilChannel::new(s3.clone(), bob.clone(), alice.public(), base_opts.clone())
                    .unwrap();

            let msg = format!(
                "epoch-{} secret payload under magic {}",
                idx + 1,
                magic.as_str()
            );
            let exts = if magic == IdexMagic::U5s2c {
                vec![IdexExtensionTlv {
                    tag: EXT_TAG_MIGRATION_NOTE,
                    critical: false,
                    value: b"v2-ready".to_vec(),
                }]
            } else {
                vec![]
            };

            let receipt = alice_ch
                .send(MessageKind::Text, msg.as_bytes(), exts)
                .await
                .unwrap();
            assert_eq!(receipt.total_shards_sent, 12); // Fixed N-1 = 12 shards (8 real + 4 decoy)
            assert_eq!(receipt.real_shards, 8);
            assert_eq!(receipt.decoy_shards, 4);
            assert_eq!(receipt.idex_magic, magic);

            let (received, new_cursor, new_etag, _) = bob_ch
                .receive_since(bob_cursor, bob_etag.as_deref())
                .await
                .unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].magic, magic);
            assert_eq!(received[0].shards_fetched, 12); // Stealth cover read fetches all 12
            assert_eq!(received[0].decoys_verified, 4);
            assert_eq!(received[0].message.body, msg.as_bytes());

            bob_cursor = new_cursor;
            bob_etag = new_etag;
        }

        // With default auto-pruning (`prune_old_epochs = true`):
        // Epochs 1 & 2 (single-pointer IDEX1/U5SV1) were automatically pruned;
        // Epoch 3 (IDX5A) + Epoch 4 (SV5MP) + Epoch 5 (U5S2C) remain in the active U5S2C ring = 3 * 12 + 1 = 37 objects!
        let listed = s3
            .list_objects_v2(Some("edge/v2/"), None, Some(1000), None)
            .await
            .unwrap();
        assert_eq!(listed.objects.len(), 3 * 12 + 1);

        // MITM / S3 server tampering test: delete 1 real shard of latest epoch -> AONT recovery MUST fail!
        let bob_ch =
            ShardVeilChannel::new(s3.clone(), bob.clone(), alice.public(), base_opts.clone())
                .unwrap();
        let insp = bob_ch.inspect_idex().await.unwrap().unwrap();
        let commit = &insp.document.current;
        let root_key = shardveil_core::identity::derive_channel_root_key(
            &bob,
            &alice.public(),
            "alpha-ops",
            base_opts.psk.as_deref(),
        )
        .unwrap();
        let sched = derive_epoch_schedule_key(
            &root_key,
            "alpha-ops",
            commit.epoch,
            &commit.envelope_id,
            &commit.mix_salt,
        );
        let slots = plan_epoch_slots(
            commit.geometry,
            &Codebook::builtin(),
            &sched,
            "edge/v2",
            commit.epoch,
        )
        .unwrap();
        let victim_real = slots.iter().find(|s| !s.is_decoy).unwrap();
        s3.delete_object(&victim_real.s3_key).await.unwrap();

        assert!(
            bob_ch
                .fetch_and_open_commit(commit, insp.magic)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn concurrent_cas_writers_and_fs_persistence_reload() {
        let tmp = std::env::temp_dir().join(format!("shardveil-fs-test-{}", uuid::Uuid::new_v4()));
        {
            let store = Arc::new(S3Store::on_disk(&tmp).unwrap());
            let mut creds = HashMap::new();
            creds.insert("AK".to_string(), "SK".to_string());
            let router = ServerBuilder {
                store: Arc::clone(&store),
                credentials: creds,
                virtual_host_domain: None,
                allow_anonymous: false,
            }
            .build_router();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });

            let s3 = S3Client::new(S3Config {
                endpoint: format!("http://{addr}"),
                bucket: "cas-bucket".into(),
                region: "us-east-1".into(),
                access_key: "AK".into(),
                secret_key: "SK".into(),
                force_path_style: true,
                multipart_threshold: 5 * 1024 * 1024,
                multipart_part_size: 5 * 1024 * 1024,
            })
            .unwrap();
            s3.create_bucket().await.unwrap();

            let alice = IdentityKeyPair::from_master_seed([0x10; 32]);
            let bob = IdentityKeyPair::from_master_seed([0x20; 32]);
            let mut opts = ChannelOptions::new("race-chan", "r");
            opts.pacing = PacingConfig::instant();
            opts.idex_magic = Some(IdexMagic::Sv5mp);
            opts.geometry.min_shard_quantum = 256;

            // Fire 4 concurrent writers racing on the exact same `.idex` atomic pointer
            let mut tasks = Vec::new();
            for i in 0..4u8 {
                let ch =
                    ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), opts.clone())
                        .unwrap();
                tasks.push(tokio::spawn(async move {
                    ch.send(MessageKind::Text, format!("msg-{i}").as_bytes(), vec![])
                        .await
                        .unwrap()
                }));
            }
            let mut epochs = Vec::new();
            for t in tasks {
                epochs.push(t.await.unwrap().epoch);
            }
            epochs.sort_unstable();
            assert_eq!(
                epochs,
                vec![1, 2, 3, 4],
                "CAS must serialize all 4 concurrent commits"
            );
            handle.abort();
        }

        // Reopen FsStore from disk in a brand-new server instance and verify Bob recovers all 4 epochs!
        let reopened = Arc::new(S3Store::on_disk(&tmp).unwrap());
        let mut creds = HashMap::new();
        creds.insert("AK".to_string(), "SK".to_string());
        let router = ServerBuilder {
            store: reopened,
            credentials: creds,
            virtual_host_domain: None,
            allow_anonymous: false,
        }
        .build_router();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let s3 = S3Client::new(S3Config {
            endpoint: format!("http://{addr}"),
            bucket: "cas-bucket".into(),
            region: "us-east-1".into(),
            access_key: "AK".into(),
            secret_key: "SK".into(),
            force_path_style: true,
            multipart_threshold: 5 * 1024 * 1024,
            multipart_part_size: 5 * 1024 * 1024,
        })
        .unwrap();
        let alice = IdentityKeyPair::from_master_seed([0x10; 32]);
        let bob = IdentityKeyPair::from_master_seed([0x20; 32]);
        let mut opts = ChannelOptions::new("race-chan", "r");
        opts.pacing = PacingConfig::instant();
        let bob_ch = ShardVeilChannel::new(s3, bob, alice.public(), opts).unwrap();

        let (msgs, cursor, _, _) = bob_ch.receive_since(0, None).await.unwrap();
        assert_eq!(cursor, 4);
        assert_eq!(
            msgs.len(),
            4,
            "SV5MP ring must preserve all 4 persisted epochs across server restart"
        );

        handle.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn multi_bucket_reed_solomon_cloud_outage_failover() {
        use shardveil_core::routing::{BucketRouter, BucketTarget, RoutingPolicy};

        // Spin up 3 independent S3 relay servers simulating 3 separate cloud providers (AWS, R2, MinIO)
        async fn spawn_cloud(bucket: &str) -> (S3Client, tokio::task::JoinHandle<()>) {
            let store = Arc::new(S3Store::in_memory());
            let mut creds = HashMap::new();
            creds.insert("AKIA_TEST".to_string(), "SECRET_TEST_KEY".to_string());
            let router = ServerBuilder {
                store,
                credentials: creds,
                virtual_host_domain: None,
                allow_anonymous: false,
            }
            .build_router();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            let s3 = make_client(addr, bucket);
            s3.create_bucket().await.unwrap();
            (s3, handle)
        }

        let (cloud_a, handle_a) = spawn_cloud("cloud-aws").await;
        let (cloud_b, handle_b) = spawn_cloud("cloud-r2").await;
        let (cloud_c, handle_c) = spawn_cloud("cloud-minio").await;

        let router = BucketRouter::new(
            vec![
                BucketTarget {
                    name: "aws".into(),
                    s3: cloud_a.clone(),
                    weight: 1,
                    mirror_idex: true,
                },
                BucketTarget {
                    name: "r2".into(),
                    s3: cloud_b.clone(),
                    weight: 1,
                    mirror_idex: true,
                },
                BucketTarget {
                    name: "minio".into(),
                    s3: cloud_c.clone(),
                    weight: 1,
                    mirror_idex: true,
                },
            ],
            RoutingPolicy::KeyedSpread,
        )
        .unwrap();

        let alice = IdentityKeyPair::from_master_seed([0xC1; 32]);
        let bob = IdentityKeyPair::from_master_seed([0xD2; 32]);

        let mut opts = ChannelOptions::new("tri-cloud-ha", "ha/v1");
        opts.pacing = PacingConfig::instant();
        opts.geometry = ShardGeometry {
            real_shards: 8,
            rs_parity_shards: 4,
            decoy_shards: 4,
            stripe_size: 64,
            min_shard_quantum: 512,
        };

        let alice_ch = ShardVeilChannel::new_multi_bucket(
            router.clone(),
            alice.clone(),
            bob.public(),
            opts.clone(),
        )
        .unwrap();
        let bob_ch = ShardVeilChannel::new_multi_bucket(router, bob, alice.public(), opts).unwrap();

        let payload = b"multi-cloud reed-solomon survival test payload across 3 providers";
        let receipt = alice_ch
            .send(MessageKind::Text, payload, vec![])
            .await
            .unwrap();
        assert_eq!(receipt.total_shards_sent, 16); // 8 real + 4 RS + 4 decoy
        assert_eq!(receipt.buckets_used, 3);
        assert_eq!(receipt.idex_mirrors_written, 3);

        // Verify horizontal spread: each bucket holds 5..6 shards (+ 1 .idex) -> NO single cloud holds >= 8!
        for (label, s3) in [("aws", &cloud_a), ("r2", &cloud_b), ("minio", &cloud_c)] {
            let objs = s3
                .list_objects_v2(Some("ha/v1/"), None, Some(100), None)
                .await
                .unwrap();
            let shard_cnt = objs
                .objects
                .iter()
                .filter(|o| !o.key.ends_with(".idex"))
                .count();
            assert!(
                (5..=6).contains(&shard_cnt),
                "cloud {label} should hold 5 or 6 shards, got {shard_cnt}"
            );
        }

        // Simulate TOTAL PRIMARY CLOUD OUTAGE: abort cloud_a (primary holding .idex + 5..6 shards)!
        handle_a.abort();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Bob MUST transparently fail over `.idex` to mirror (r2/minio) AND reconstruct lost shards via Reed-Solomon!
        let (received, cursor, _, _) = bob_ch.receive_since(0, None).await.unwrap();
        assert_eq!(cursor, 1);
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].message.body, payload);
        assert!(received[0].missing_or_corrupt > 0);

        // Simulate SECOND CLOUD OUTAGE (2 of 3 clouds down -> only 4 coded shards remain < K=8) -> MUST FAIL cleanly!
        handle_b.abort();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(bob_ch.receive_since(0, None).await.is_err());

        handle_c.abort();
    }

    #[tokio::test]
    async fn bounded_object_count_auto_pruning_prevents_unbounded_growth() {
        let (addr, _) = spawn_test_s3().await;
        let s3 = make_client(addr, "bounded-bucket");
        s3.ensure_bucket().await.unwrap();

        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();

        // 1. Default Direct (1+0+0) SV5MP (8-epoch history + 1 current = 9 epochs): 13 commits -> exact 9*1 + 1 = 10 objects!
        let mut opts_direct = ChannelOptions::new("direct-ring", "direct-ring");
        opts_direct.pacing = PacingConfig::instant();
        opts_direct.idex_magic = Some(IdexMagic::Sv5mp);
        assert!(opts_direct.prune_old_epochs);
        assert_eq!(opts_direct.geometry, ShardGeometry::direct());
        let ch_direct =
            ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), opts_direct).unwrap();
        for i in 1..=13u64 {
            ch_direct
                .send(MessageKind::Text, format!("direct-{i}").as_bytes(), vec![])
                .await
                .unwrap();
        }
        let direct_list = s3
            .list_objects_v2(Some("direct-ring/"), None, Some(1000), None)
            .await
            .unwrap();
        assert_eq!(direct_list.objects.len(), 9 + 1); // Exact 10 objects!

        // 2. Classic 8+4 SV5MP: sending 13 epochs MUST stay <= 9*12 + 1 = 109 objects!
        let mut opts_ring = ChannelOptions::new("ring-ch", "ring");
        opts_ring.geometry = ShardGeometry::covert_8_4();
        opts_ring.pacing = PacingConfig::instant();
        opts_ring.idex_magic = Some(IdexMagic::Sv5mp);
        let ch_ring =
            ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), opts_ring).unwrap();
        for i in 1..=13u64 {
            ch_ring
                .send(MessageKind::Text, format!("msg-{i}").as_bytes(), vec![])
                .await
                .unwrap();
        }
        let ring_list = s3
            .list_objects_v2(Some("ring/"), None, Some(1000), None)
            .await
            .unwrap();
        assert_eq!(ring_list.objects.len(), 9 * 12 + 1); // Exact 109 objects, NEVER 13*12+1 = 157!

        // 3. Single-pointer U5SV1 (8+4): sending 5 epochs MUST stay strictly constant at 1*12 + 1 = 13 objects!
        let mut opts_single = ChannelOptions::new("single-ch", "single");
        opts_single.geometry = ShardGeometry::covert_8_4();
        opts_single.pacing = PacingConfig::instant();
        opts_single.idex_magic = Some(IdexMagic::U5sv1);
        let ch_single =
            ShardVeilChannel::new(s3.clone(), alice, bob.public(), opts_single).unwrap();
        for i in 1..=5u64 {
            ch_single
                .send(MessageKind::Text, format!("single-{i}").as_bytes(), vec![])
                .await
                .unwrap();
        }
        let single_list = s3
            .list_objects_v2(Some("single/"), None, Some(1000), None)
            .await
            .unwrap();
        assert_eq!(single_list.objects.len(), 12 + 1); // Exact 13 objects!
    }

    #[tokio::test]
    async fn flexible_sharding_and_private_bucket_plaintext_with_downgrade_guard() {
        use shardveil_core::mode::EncryptionMode;

        let (addr, _) = spawn_test_s3().await;
        let s3 = make_client(addr, "flex-bucket");
        s3.ensure_bucket().await.unwrap();

        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();

        // A. Dynamic sharding on an encrypted channel (1+0+0 -> 2+0+1 -> 4+0+0): receiver adapts automatically!
        let mut rx_enc_opts = ChannelOptions::new("flex-enc", "flex-enc");
        rx_enc_opts.pacing = PacingConfig::instant();
        let bob_enc =
            ShardVeilChannel::new(s3.clone(), bob.clone(), alice.public(), rx_enc_opts).unwrap();

        let geometries = [
            ("direct-1+0+0", ShardGeometry::direct(), 1usize),
            ("lite-2+0+1", ShardGeometry::lite(), 3usize),
            (
                "custom-4+0+0",
                ShardGeometry {
                    real_shards: 4,
                    rs_parity_shards: 0,
                    decoy_shards: 0,
                    stripe_size: 32,
                    min_shard_quantum: 0,
                },
                4usize,
            ),
        ];
        let mut cursor = 0u64;
        for (label, geom, expected_shards) in geometries {
            let mut tx_opts = ChannelOptions::new("flex-enc", "flex-enc");
            tx_opts.geometry = geom;
            tx_opts.pacing = PacingConfig::instant();
            let alice_tx =
                ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), tx_opts).unwrap();
            let rec = alice_tx
                .send(MessageKind::Text, label.as_bytes(), vec![])
                .await
                .unwrap();
            assert_eq!(rec.total_shards_sent, expected_shards);
            assert_eq!(rec.encryption, EncryptionMode::U5sv1);

            let (envs, next_cur, _, _) = bob_enc.receive_since(cursor, None).await.unwrap();
            assert_eq!(envs.len(), 1);
            assert_eq!(envs[0].message.body, label.as_bytes());
            cursor = next_cur;
        }

        // B. Private-bucket plaintext mode (`EncryptionMode::None` + 1+0+0 unsharded):
        let mut plain_opts = ChannelOptions::new("priv-plain", "priv-plain");
        plain_opts.encryption = EncryptionMode::None;
        plain_opts.geometry = ShardGeometry::direct();
        plain_opts.pacing = PacingConfig::instant();

        let alice_plain =
            ShardVeilChannel::new(s3.clone(), alice.clone(), bob.public(), plain_opts.clone())
                .unwrap();
        let bob_plain =
            ShardVeilChannel::new(s3.clone(), bob.clone(), alice.public(), plain_opts).unwrap();

        let rec_p = alice_plain
            .send(
                MessageKind::Text,
                b"private-bucket-raw-plaintext-ok",
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(rec_p.total_shards_sent, 1);
        assert_eq!(rec_p.encryption, EncryptionMode::None);

        // Verify stored objects in S3 are genuinely unencrypted & human-inspectable
        let idex_obj = s3.get_object("priv-plain/.idex").await.unwrap().unwrap();
        let idex_json = std::str::from_utf8(&idex_obj.body[24..]).unwrap();
        assert!(idex_json.contains("\"encryption\":\"none\""));
        let list_p = s3
            .list_objects_v2(Some("priv-plain/"), None, Some(100), None)
            .await
            .unwrap();
        assert_eq!(list_p.objects.len(), 2); // 1 data object + 1 .idex!
        let data_key = list_p
            .objects
            .iter()
            .find(|o| !o.key.ends_with(".idex"))
            .unwrap()
            .key
            .clone();
        let data_obj = s3.get_object(&data_key).await.unwrap().unwrap();
        assert!(
            data_obj
                .body
                .windows(b"private-bucket-raw-plaintext-ok".len())
                .any(|w| w == b"private-bucket-raw-plaintext-ok")
        );

        // Explicit plaintext reader decodes cleanly
        let (p_envs, _, _, _) = bob_plain.receive_since(0, None).await.unwrap();
        assert_eq!(p_envs.len(), 1);
        assert_eq!(p_envs[0].encryption, EncryptionMode::None);
        assert_eq!(p_envs[0].message.body, b"private-bucket-raw-plaintext-ok");

        // CRITICAL anti-downgrade test: an ENCRYPTED reader MUST refuse plaintext `.idex`!
        let mut strict_opts = ChannelOptions::new("priv-plain", "priv-plain");
        strict_opts.encryption = EncryptionMode::U5sv1;
        strict_opts.pacing = PacingConfig::instant();
        let bob_strict =
            ShardVeilChannel::new(s3.clone(), bob, alice.public(), strict_opts).unwrap();
        assert!(bob_strict.receive_since(0, None).await.is_err());
    }
}

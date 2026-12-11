//! Reproducible Single-Cloud S3 / Tencent COS / Cloudflare R2 / AWS S3 Benchmark Suite.
//!
//! Run against any S3-compatible bucket via environment variables (no hardcoded credentials):
//! ```sh
//! SHARDVEIL_BENCH_PROVIDER=cos \
//! SHARDVEIL_BENCH_REGION=ap-guangzhou \
//! SHARDVEIL_BENCH_BUCKET=my-bucket \
//! SHARDVEIL_BENCH_ACCESS_KEY=... \
//! SHARDVEIL_BENCH_SECRET_KEY=... \
//! cargo run --release --package shardveil-core --example s3_bench
//! ```

use anyhow::{Context, Result};
use rand_core::{OsRng, RngCore};
use shardveil_core::aont::{aont_decode, aont_encode};
use shardveil_core::codebook::Codebook;
use shardveil_core::identity::{IdentityKeyPair, derive_channel_root_key};
use shardveil_core::mode::{CloudProvider, OperationMode};
use shardveil_core::pacing::DynamicRateConfig;
use shardveil_core::s3_client::{
    DEFAULT_MULTIPART_PART_SIZE, DEFAULT_MULTIPART_THRESHOLD, S3Client, S3Config,
};
use shardveil_core::shard::{
    ShardGeometry, build_shard_batch, derive_epoch_schedule_key, recover_aont_package_with_stats,
};
use shardveil_core::transport::{ChannelOptions, ShardVeilChannel};
use shardveil_core::u5sv1::{MessageKind, SealOptions, open_u5sv1, seal_u5sv1};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn avg(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.iter().sum::<f64>() / vals.len() as f64
}

fn run_local_crypto_bench() -> Result<()> {
    println!(
        "\n=== 1. Local CPU Crypto & Sharding Pipeline (Release, Incompressible Random Bytes) ==="
    );
    let alice = IdentityKeyPair::generate();
    let bob = IdentityKeyPair::generate();
    let cb = Codebook::builtin();
    let root = derive_channel_root_key(&alice, &bob.public(), "cpu-bench", None)?;

    println!(
        "{:<14} {:<10} {:<14} {:<14} {:<14} {:<14}",
        "Profile", "Payload", "Seal+Shard ms", "Open+Rec ms", "Seal MB/s", "Open MB/s"
    );

    for (label, geom) in [
        ("8+4 Default", ShardGeometry::default()),
        (
            "8+4+4 RS",
            ShardGeometry {
                real_shards: 8,
                rs_parity_shards: 4,
                decoy_shards: 4,
                stripe_size: 64,
                min_shard_quantum: 4096,
            },
        ),
    ] {
        for &(size_label, size_bytes, iters) in &[
            ("1 KiB", 1024usize, 30usize),
            ("64 KiB", 64 * 1024, 20),
            ("1 MiB", 1024 * 1024, 8),
        ] {
            let mut payload = vec![0u8; size_bytes];
            OsRng.fill_bytes(&mut payload);

            let mut seal_ms = Vec::with_capacity(iters);
            let mut open_ms = Vec::with_capacity(iters);

            for i in 1..=(iters as u64) {
                let mut mix_salt = [0u8; 16];
                OsRng.fill_bytes(&mut mix_salt);

                let t0 = Instant::now();
                let opts = SealOptions::new("cpu-bench", i, i, MessageKind::Binary);
                let (env, env_id) = seal_u5sv1(&alice, &bob.public(), &payload, &opts)?;
                let aont = aont_encode(&env)?;
                let sched = derive_epoch_schedule_key(&root, "cpu-bench", i, &env_id, &mix_salt);
                let batch = build_shard_batch(&aont, geom, &cb, &sched, "bench", i)?;
                seal_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

                let dl: HashMap<u16, Vec<u8>> = batch
                    .shards
                    .into_iter()
                    .map(|s| (s.slot_index, s.bytes))
                    .collect();

                let t1 = Instant::now();
                let (rec_aont, _) = recover_aont_package_with_stats(
                    &dl,
                    aont.len(),
                    geom,
                    &cb,
                    &sched,
                    i,
                    if geom.rs_parity_shards == 0 {
                        Some(batch.shard_root_hash)
                    } else {
                        None
                    },
                )?;
                let rec_env = aont_decode(&rec_aont)?;
                let msg = open_u5sv1(&bob, &alice.public(), "cpu-bench", None, &rec_env)?;
                assert_eq!(msg.body.len(), size_bytes);
                open_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
            }

            let s_avg = avg(&seal_ms);
            let o_avg = avg(&open_ms);
            let mb = size_bytes as f64 / (1024.0 * 1024.0);
            println!(
                "{:<14} {:<10} {:<14.2} {:<14.2} {:<14.2} {:<14.2}",
                label,
                size_label,
                s_avg,
                o_avg,
                mb / (s_avg / 1000.0),
                mb / (o_avg / 1000.0)
            );
        }
    }
    Ok(())
}

async fn cleanup_prefix(s3: &S3Client, prefix: &str) -> Result<usize> {
    let mut token: Option<String> = None;
    let mut all_keys = Vec::new();
    loop {
        let res = s3
            .list_objects_v2(Some(prefix), None, Some(1000), token.as_deref())
            .await?;
        for obj in res.objects {
            all_keys.push(obj.key);
        }
        if !res.is_truncated {
            break;
        }
        token = res.next_continuation_token;
    }
    if all_keys.is_empty() {
        return Ok(0);
    }
    let count = all_keys.len();
    for chunk in all_keys.chunks(500) {
        for key in chunk {
            let _ = s3.delete_object(key).await;
        }
    }
    Ok(count)
}

#[tokio::main]
async fn main() -> Result<()> {
    run_local_crypto_bench()?;

    let Ok(bucket) = std::env::var("SHARDVEIL_BENCH_BUCKET") else {
        println!(
            "\n(Set SHARDVEIL_BENCH_BUCKET / ACCESS_KEY / SECRET_KEY to run live S3/COS benchmarks)"
        );
        return Ok(());
    };
    let provider_str = std::env::var("SHARDVEIL_BENCH_PROVIDER").unwrap_or_else(|_| "cos".into());
    let provider = CloudProvider::parse(&provider_str)?;
    let region = std::env::var("SHARDVEIL_BENCH_REGION")
        .unwrap_or_else(|_| provider.default_region().to_string());
    let endpoint = std::env::var("SHARDVEIL_BENCH_ENDPOINT")
        .ok()
        .or_else(|| provider.default_endpoint(&region))
        .context("SHARDVEIL_BENCH_ENDPOINT required for this provider")?;
    let access_key = std::env::var("SHARDVEIL_BENCH_ACCESS_KEY")
        .context("SHARDVEIL_BENCH_ACCESS_KEY required")?;
    let secret_key = std::env::var("SHARDVEIL_BENCH_SECRET_KEY")
        .context("SHARDVEIL_BENCH_SECRET_KEY required")?;
    let base_prefix =
        std::env::var("SHARDVEIL_BENCH_PREFIX").unwrap_or_else(|_| "shardveil-bench".into());

    let keep_objects = std::env::var("SHARDVEIL_BENCH_KEEP_OBJECTS").as_deref() == Ok("1");
    let run_prefix = if let Ok(explicit) = std::env::var("SHARDVEIL_BENCH_EXPLICIT_PREFIX") {
        explicit.trim_matches('/').to_string()
    } else {
        let run_id = format!("sv-bench-{}", chrono::Utc::now().timestamp());
        if base_prefix.trim_matches('/').is_empty() {
            run_id
        } else {
            format!("{}/{}", base_prefix.trim_matches('/'), run_id)
        }
    };

    println!(
        "\n=== 2. Live Single-Cloud Benchmark: provider={provider:?}, region={region}, prefix={run_prefix} ==="
    );

    let s3_cfg = S3Config {
        endpoint,
        bucket,
        region: region.clone(),
        access_key,
        secret_key,
        force_path_style: provider.default_force_path_style(),
        multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
        multipart_part_size: DEFAULT_MULTIPART_PART_SIZE,
    };

    let cleanup_client =
        S3Client::with_rate_config(s3_cfg.clone(), DynamicRateConfig::unlimited())?;
    if std::env::var("SHARDVEIL_BENCH_CLEANUP_ONLY").as_deref() == Ok("1") {
        let mut deleted = 0usize;
        if let Ok(extra) = std::env::var("SHARDVEIL_BENCH_CLEANUP_PREFIXES") {
            for p in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                deleted += cleanup_prefix(&cleanup_client, p).await?;
            }
        }
        println!("Cleaned up {deleted} temporary objects from cloud bucket.");
        return Ok(());
    }
    let alice = IdentityKeyPair::generate();
    let bob = IdentityKeyPair::generate();

    // Benchmark A: All 4 Modes on 1 KiB payload (warm TLS connection, 6 rounds each after 1 warmup)
    println!(
        "\n--- 2A. Operation Mode Comparison (1 KiB incompressible payload, single-cloud) ---"
    );
    println!(
        "{:<11} {:<10} {:<10} {:<11} {:<11} {:<11} {:<11} {:<12}",
        "Mode", "Shards", "PerShard", "Send P50", "Send Avg", "Recv P50", "Recv Avg", "Wire Total"
    );

    let mut payload_1k = vec![0u8; 1024];
    OsRng.fill_bytes(&mut payload_1k);

    for mode in [
        OperationMode::Turbo,
        OperationMode::Balanced,
        OperationMode::Resilient,
        OperationMode::Ghost,
    ] {
        let bundle = mode.resolve();
        let ns = format!("{run_prefix}/mode-{}", mode.as_str());
        let s3_tx = S3Client::with_rate_config(s3_cfg.clone(), bundle.rate.clone())?;
        let s3_rx = S3Client::with_rate_config(s3_cfg.clone(), bundle.rate.clone())?;

        let opts = ChannelOptions {
            channel_id: format!("bench-{}", mode.as_str()),
            namespace: ns,
            psk: None,
            geometry: bundle.geometry,
            codebook: Arc::new(Codebook::builtin()),
            idex_magic: None,
            pacing: bundle.pacing,
            prune_old_epochs: true,
        };
        let tx_ch = ShardVeilChannel::new(s3_tx, alice.clone(), bob.public(), opts.clone())?;
        let rx_ch = ShardVeilChannel::new(s3_rx, bob.clone(), alice.public(), opts)?;

        // Warmup round (TLS handshake + genesis .idex)
        let w = tx_ch.send(MessageKind::Binary, &payload_1k, vec![]).await?;
        let (_, mut cursor, mut etag, _) = rx_ch.receive_since(0, None).await?;
        assert_eq!(cursor, w.epoch);

        let rounds = if mode == OperationMode::Ghost { 4 } else { 6 };
        let mut send_ms = Vec::with_capacity(rounds);
        let mut recv_ms = Vec::with_capacity(rounds);
        let mut per_shard = 0usize;
        let mut total_shards = 0usize;

        for _ in 0..rounds {
            let t0 = Instant::now();
            let rec = tx_ch.send(MessageKind::Binary, &payload_1k, vec![]).await?;
            send_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            per_shard = rec.per_shard_bytes;
            total_shards = rec.total_shards_sent;

            let t1 = Instant::now();
            let (envs, next_cur, next_etag, _) =
                rx_ch.receive_since(cursor, etag.as_deref()).await?;
            recv_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(envs.len(), 1);
            assert_eq!(envs[0].message.body, payload_1k);
            cursor = next_cur;
            etag = next_etag;
        }

        send_ms.sort_by(|a, b| a.total_cmp(b));
        recv_ms.sort_by(|a, b| a.total_cmp(b));
        let wire_kib = (per_shard * total_shards) as f64 / 1024.0;
        println!(
            "{:<11} {:<10} {:<10} {:<11} {:<11} {:<11} {:<11} {:<12}",
            mode.as_str(),
            format!(
                "{}+{}+{}",
                bundle.geometry.real_shards,
                bundle.geometry.rs_parity_shards,
                bundle.geometry.decoy_shards
            ),
            format!("{per_shard} B"),
            format!("{:.0} ms", percentile(&send_ms, 0.5)),
            format!("{:.0} ms", avg(&send_ms)),
            format!("{:.0} ms", percentile(&recv_ms, 0.5)),
            format!("{:.0} ms", avg(&recv_ms)),
            format!("{wire_kib:.1} KiB")
        );
    }

    // Benchmark B: Payload Scaling (turbo & balanced across 1 KiB, 32 KiB, 256 KiB, 1 MiB)
    println!(
        "\n--- 2B. Payload Scaling & Throughput (Incompressible Random Bytes, Single-Cloud) ---"
    );
    println!(
        "{:<10} {:<10} {:<10} {:<10} {:<11} {:<11} {:<10}",
        "Mode", "Payload", "Send Avg", "Recv Avg", "Send Rate", "Recv Rate", "Wire Ratio"
    );

    for mode in [OperationMode::Turbo, OperationMode::Balanced] {
        let bundle = mode.resolve();
        let ns = format!("{run_prefix}/scale-{}", mode.as_str());
        let s3_tx = S3Client::with_rate_config(s3_cfg.clone(), bundle.rate.clone())?;
        let s3_rx = S3Client::with_rate_config(s3_cfg.clone(), bundle.rate.clone())?;
        let opts = ChannelOptions {
            channel_id: format!("scale-{}", mode.as_str()),
            namespace: ns,
            psk: None,
            geometry: bundle.geometry,
            codebook: Arc::new(Codebook::builtin()),
            idex_magic: None,
            pacing: bundle.pacing,
            prune_old_epochs: true,
        };
        let tx_ch = ShardVeilChannel::new(s3_tx, alice.clone(), bob.public(), opts.clone())?;
        let rx_ch = ShardVeilChannel::new(s3_rx, bob.clone(), alice.public(), opts)?;

        // Warmup
        tx_ch.send(MessageKind::Binary, b"warmup", vec![]).await?;
        let (_, mut cursor, mut etag, _) = rx_ch.receive_since(0, None).await?;

        for &(label, size, rounds) in &[
            ("1 KiB", 1024usize, 4usize),
            ("32 KiB", 32 * 1024, 4),
            ("256 KiB", 256 * 1024, 3),
            ("1 MiB", 1024 * 1024, 3),
        ] {
            let mut data = vec![0u8; size];
            OsRng.fill_bytes(&mut data);
            let mut s_ms = Vec::with_capacity(rounds);
            let mut r_ms = Vec::with_capacity(rounds);
            let mut wire_bytes = 0usize;

            for _ in 0..rounds {
                let t0 = Instant::now();
                let rec = tx_ch.send(MessageKind::Binary, &data, vec![]).await?;
                s_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                wire_bytes = rec.per_shard_bytes * rec.total_shards_sent;

                let t1 = Instant::now();
                let (envs, next_cur, next_etag, _) =
                    rx_ch.receive_since(cursor, etag.as_deref()).await?;
                r_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(envs.len(), 1);
                assert_eq!(envs[0].message.body.len(), size);
                cursor = next_cur;
                etag = next_etag;
            }
            let s_avg = avg(&s_ms);
            let r_avg = avg(&r_ms);
            let kib = size as f64 / 1024.0;
            let s_rate = kib / (s_avg / 1000.0);
            let r_rate = kib / (r_avg / 1000.0);
            let ratio = wire_bytes as f64 / size as f64;
            println!(
                "{:<10} {:<10} {:<10} {:<10} {:<11} {:<11} {:<10}",
                mode.as_str(),
                label,
                format!("{s_avg:.0} ms"),
                format!("{r_avg:.0} ms"),
                if s_rate >= 1024.0 {
                    format!("{:.2} MiB/s", s_rate / 1024.0)
                } else {
                    format!("{s_rate:.1} KiB/s")
                },
                if r_rate >= 1024.0 {
                    format!("{:.2} MiB/s", r_rate / 1024.0)
                } else {
                    format!("{r_rate:.1} KiB/s")
                },
                format!("{ratio:.2}x")
            );
        }
    }

    // Benchmark C: Zero-Egress 304 Not Modified Idle Poll Latency (15 rounds)
    println!(
        "\n--- 2C. Zero-Egress Idle Poll (.idex If-None-Match -> 304 Not Modified, 15 rounds) ---"
    );
    let poll_ns = format!("{run_prefix}/mode-turbo");
    let idex_key = format!("{poll_ns}/.idex");
    let first = cleanup_client
        .get_object(&idex_key)
        .await?
        .context("missing .idex for 304 bench")?;
    let mut poll_ms = Vec::with_capacity(15);
    for _ in 0..15 {
        let t0 = Instant::now();
        let res = cleanup_client
            .get_object_with_options(&idex_key, None, Some(&first.etag))
            .await?;
        poll_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        assert!(res.is_none(), "expected 304 Not Modified");
    }
    poll_ms.sort_by(|a, b| a.total_cmp(b));
    println!(
        "304 Not Modified poll: P50={:.1} ms, P95={:.1} ms, Avg={:.1} ms (0 B response body)",
        percentile(&poll_ms, 0.5),
        percentile(&poll_ms, 0.95),
        avg(&poll_ms)
    );

    // Benchmark D: Private Bucket Access Check + Bounded Object Count Auto-Pruning Proof
    println!("\n--- 2D. Private Bucket Access Check & Bounded Object Count (Auto-Pruning) ---");
    let anon_url = if s3_cfg.force_path_style {
        format!(
            "{}/{}/{}",
            s3_cfg.endpoint.trim_end_matches('/'),
            s3_cfg.bucket,
            idex_key
        )
    } else {
        let u = url::Url::parse(&s3_cfg.endpoint)?;
        format!(
            "{}://{}.{}/{}",
            u.scheme(),
            s3_cfg.bucket,
            u.host_str().unwrap_or_default(),
            idex_key
        )
    };
    let anon_status = reqwest::Client::new().get(&anon_url).send().await?.status();
    println!(
        "Anonymous unauthenticated GET .idex -> HTTP {anon_status} (expected 403 on private bucket)"
    );

    // D1: U5SV1 single-pointer magic across 4 commits -> stays constant at 13 objects!
    let u5_ns = format!("{run_prefix}/demo-u5sv1-fixed13");
    let mut u5_opts = ChannelOptions::new("demo-u5sv1", &u5_ns);
    u5_opts.geometry = OperationMode::Turbo.resolve().geometry;
    u5_opts.pacing = OperationMode::Turbo.resolve().pacing;
    u5_opts.idex_magic = Some(shardveil_core::idex::IdexMagic::U5sv1);
    u5_opts.prune_old_epochs = true;
    let u5_ch = ShardVeilChannel::new(
        S3Client::with_rate_config(s3_cfg.clone(), OperationMode::Turbo.resolve().rate)?,
        alice.clone(),
        bob.public(),
        u5_opts,
    )?;
    for ep in 1..=4u64 {
        u5_ch
            .send(
                MessageKind::Text,
                format!("Private COS U5SV1 fixed-13 demo message #{ep}").as_bytes(),
                vec![],
            )
            .await?;
        let cnt = cleanup_client
            .list_objects_v2(Some(&format!("{u5_ns}/")), None, Some(1000), None)
            .await?
            .objects
            .len();
        println!(
            "  [U5SV1 single-pointer] after epoch #{ep}: live bucket objects = {cnt} (constant 12 shards + 1 .idex)"
        );
    }

    // D2: SV5MP 8-history sliding-window ring across 12 commits -> caps at exact 109 objects (9 * 12 + 1)!
    let ring_ns = format!("{run_prefix}/demo-sv5mp-window109");
    let mut ring_opts = ChannelOptions::new("demo-sv5mp", &ring_ns);
    ring_opts.geometry = OperationMode::Turbo.resolve().geometry;
    ring_opts.pacing = OperationMode::Turbo.resolve().pacing;
    ring_opts.idex_magic = Some(shardveil_core::idex::IdexMagic::Sv5mp);
    ring_opts.prune_old_epochs = true;
    let ring_ch = ShardVeilChannel::new(
        S3Client::with_rate_config(s3_cfg.clone(), OperationMode::Turbo.resolve().rate)?,
        alice.clone(),
        bob.public(),
        ring_opts,
    )?;
    for ep in 1..=12u64 {
        ring_ch
            .send(
                MessageKind::Text,
                format!("Private COS SV5MP sliding-window demo message #{ep}").as_bytes(),
                vec![],
            )
            .await?;
        if matches!(ep, 1 | 9 | 10 | 11 | 12) {
            let cnt = cleanup_client
                .list_objects_v2(Some(&format!("{ring_ns}/")), None, Some(1000), None)
                .await?
                .objects
                .len();
            println!(
                "  [SV5MP 8-ring window]  after epoch #{ep:>2}: live bucket objects = {cnt} (bounded <= 9*12 + 1 = 109)"
            );
        }
    }

    if keep_objects {
        println!(
            "\nSHARDVEIL_BENCH_KEEP_OBJECTS=1 set — keeping all interactive demo objects under '{run_prefix}/' for inspection."
        );
    } else {
        let mut deleted = cleanup_prefix(&cleanup_client, &run_prefix).await?;
        if let Ok(extra) = std::env::var("SHARDVEIL_BENCH_CLEANUP_PREFIXES") {
            for p in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                deleted += cleanup_prefix(&cleanup_client, p).await?;
            }
        }
        println!("\nCleaned up {deleted} temporary benchmark objects from cloud bucket.");
    }
    Ok(())
}

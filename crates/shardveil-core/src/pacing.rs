//! Controlled Concurrency & Jittered Latency Pacing Engine.
//!
//! Balances three competing goals for S3 covert channels:
//! - **Stealth**: Shuffles shard dispatch order, limits concurrent request bursts, adds
//!   per-shard and pre-`.idex` commit settle jitter, and supports full-decoy cover reads.
//! - **Security**: Eliminates deterministic timing fingerprints (e.g., always uploading slot 0
//!   first or writing `.idex` 0ms after the final real shard).
//! - **Performance**: Executes shard PUTs/GETs concurrently within a bounded semaphore and
//!   offers `performance`, `balanced`, and `stealth` profiles plus adaptive 429/503 backoff.

use anyhow::{Result, bail};
use futures_util::future::join_all;
use rand::Rng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PacingProfile {
    /// Low-burst, high-jitter, full decoy cover reads. Best for hostile traffic monitors.
    Stealth,
    /// Recommended default: 4-way bounded concurrency, moderate jitter, full decoy cover reads.
    Balanced,
    /// High-throughput / low-latency profile for tunnels and local benchmarks.
    Performance,
}

impl PacingProfile {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stealth" => Ok(Self::Stealth),
            "balanced" => Ok(Self::Balanced),
            "performance" | "perf" | "fast" => Ok(Self::Performance),
            other => bail!(
                "unknown pacing profile '{other}'; expected stealth, balanced, or performance"
            ),
        }
    }

    pub fn into_config(self) -> PacingConfig {
        match self {
            PacingProfile::Stealth => PacingConfig {
                max_concurrency: 2,
                shard_jitter_min_ms: 80,
                shard_jitter_max_ms: 260,
                commit_settle_min_ms: 120,
                commit_settle_max_ms: 350,
                poll_min_ms: 800,
                poll_max_ms: 4000,
                fetch_decoys: true,
                shuffle_order: true,
                retry_max_attempts: 5,
                retry_base_ms: 150,
            },
            PacingProfile::Balanced => PacingConfig {
                max_concurrency: 4,
                shard_jitter_min_ms: 15,
                shard_jitter_max_ms: 65,
                commit_settle_min_ms: 25,
                commit_settle_max_ms: 80,
                poll_min_ms: 250,
                poll_max_ms: 1500,
                fetch_decoys: true,
                shuffle_order: true,
                retry_max_attempts: 4,
                retry_base_ms: 100,
            },
            PacingProfile::Performance => PacingConfig {
                max_concurrency: 6,
                shard_jitter_min_ms: 0,
                shard_jitter_max_ms: 10,
                commit_settle_min_ms: 0,
                commit_settle_max_ms: 8,
                poll_min_ms: 40,
                poll_max_ms: 350,
                fetch_decoys: false,
                shuffle_order: true,
                retry_max_attempts: 3,
                retry_base_ms: 50,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacingConfig {
    pub max_concurrency: usize,
    pub shard_jitter_min_ms: u64,
    pub shard_jitter_max_ms: u64,
    pub commit_settle_min_ms: u64,
    pub commit_settle_max_ms: u64,
    pub poll_min_ms: u64,
    pub poll_max_ms: u64,
    /// When `true`, receiver fetches decoy shards alongside real shards in shuffled order
    /// so S3 access logs cannot distinguish real slots from decoy slots.
    pub fetch_decoys: bool,
    pub shuffle_order: bool,
    pub retry_max_attempts: usize,
    pub retry_base_ms: u64,
}

impl Default for PacingConfig {
    fn default() -> Self {
        PacingProfile::Balanced.into_config()
    }
}

impl PacingConfig {
    /// Zero-delay profile specifically for deterministic unit tests and local micro-benchmarks.
    pub fn instant() -> Self {
        Self {
            max_concurrency: 6,
            shard_jitter_min_ms: 0,
            shard_jitter_max_ms: 0,
            commit_settle_min_ms: 0,
            commit_settle_max_ms: 0,
            poll_min_ms: 10,
            poll_max_ms: 50,
            fetch_decoys: true,
            shuffle_order: true,
            retry_max_attempts: 3,
            retry_base_ms: 20,
        }
    }

    pub fn sample_shard_jitter(&self) -> Duration {
        sample_range_ms(self.shard_jitter_min_ms, self.shard_jitter_max_ms)
    }

    pub fn sample_commit_settle(&self) -> Duration {
        sample_range_ms(self.commit_settle_min_ms, self.commit_settle_max_ms)
    }

    /// Adaptive poll delay that backs off smoothly while idle and resets to `poll_min_ms` when active.
    pub fn sample_poll_delay(&self, consecutive_idle: u32) -> Duration {
        let shift = consecutive_idle.min(6);
        let base = self
            .poll_min_ms
            .saturating_mul(1u64 << shift)
            .min(self.poll_max_ms);
        let jitter_span = (base / 5).max(1);
        let low = base.saturating_sub(jitter_span);
        let high = base
            .saturating_add(jitter_span)
            .min(self.poll_max_ms.max(base));
        sample_range_ms(low, high)
    }

    pub fn sample_retry_backoff(&self, attempt: usize) -> Duration {
        let mult = 1u64 << (attempt.min(5) as u32);
        let upper = self.retry_base_ms.saturating_mul(mult).max(10);
        sample_range_ms(upper / 2, upper)
    }
}

fn sample_range_ms(min_ms: u64, max_ms: u64) -> Duration {
    let hi = max_ms.max(min_ms);
    if hi == 0 {
        return Duration::ZERO;
    }
    let val = if hi == min_ms {
        min_ms
    } else {
        rand::thread_rng().gen_range(min_ms..=hi)
    };
    Duration::from_millis(val)
}

/// Execute async shard operations with bounded concurrency, randomized order, and controlled jitter.
pub async fn run_paced_batch<T, R, F, Fut>(
    mut items: Vec<T>,
    config: &PacingConfig,
    op: F,
) -> Result<Vec<R>>
where
    F: Fn(T) -> Fut + Sync,
    Fut: Future<Output = Result<R>>,
{
    if config.shuffle_order && items.len() > 1 {
        let mut rng = rand::thread_rng();
        items.shuffle(&mut rng);
    }

    let permits = config.max_concurrency.max(1);
    let sem = Arc::new(Semaphore::new(permits));
    let op_ref = &op;

    let futures = items.into_iter().enumerate().map(|(idx, item)| {
        let sem = Arc::clone(&sem);
        let stagger = if idx == 0 {
            Duration::ZERO
        } else {
            config.sample_shard_jitter()
        };
        async move {
            let _permit = sem.acquire_owned().await.expect("semaphore open");
            if !stagger.is_zero() {
                tokio::time::sleep(stagger).await;
            }
            op_ref(item).await
        }
    });

    let results = join_all(futures).await;
    let mut out = Vec::with_capacity(results.len());
    for res in results {
        out.push(res?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn run_paced_batch_respects_max_concurrency() {
        let cfg = PacingConfig {
            max_concurrency: 3,
            shard_jitter_min_ms: 2,
            shard_jitter_max_ms: 5,
            ..PacingConfig::instant()
        };

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let items: Vec<usize> = (0..12).collect();
        let results = run_paced_batch(items, &cfg, |v| {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(8)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(v * 2)
            }
        })
        .await
        .unwrap();

        assert_eq!(results.len(), 12);
        assert!(peak.load(Ordering::SeqCst) <= 3);
    }
}

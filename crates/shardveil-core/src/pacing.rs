//! Controlled Concurrency, Jittered Latency Pacing & Dynamic AIMD Rate / Cost Guard Engine.
//!
//! Balances three competing goals for multi-cloud S3 covert channels:
//! - **Stealth**: Shuffles shard dispatch order, limits concurrent bursts, adds per-shard and
//!   pre-`.idex` commit settle jitter, and supports full decoy cover reads.
//! - **Anti-Throttling (Dynamic AIMD)**: Automatically probes up request rate (additive increase)
//!   while cloud S3 endpoints are healthy, and immediately halves rate (multiplicative decrease)
//!   on HTTP `429 TooManyRequests`, `503 SlowDown`, or RTT spikes, honoring `Retry-After`.
//! - **Cost Protection (Egress / Bandwidth Budget)**: Enforces a sliding-window per-minute byte
//!   budget (`max_bytes_per_minute`) to prevent surprise cloud S3 egress/request bills.

use anyhow::{Result, bail};
use futures_util::future::join_all;
use rand::Rng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PacingProfile {
    /// Low-burst, high-jitter, full decoy cover reads. Best for hostile traffic monitors.
    Stealth,
    /// Recommended default: 4-way bounded concurrency, moderate jitter, full decoy cover reads.
    Balanced,
    /// High-throughput / low-latency / low-cost profile for tunnels and local benchmarks.
    Performance,
}

impl PacingProfile {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stealth" | "ghost" => Ok(Self::Stealth),
            "balanced" => Ok(Self::Balanced),
            "performance" | "perf" | "fast" | "turbo" => Ok(Self::Performance),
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

/// Configuration for the dynamic AIMD request rate & sliding-window bandwidth budget guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicRateConfig {
    pub enabled: bool,
    pub initial_rps: f64,
    pub min_rps: f64,
    pub max_rps: f64,
    /// Additive RPS increase per healthy low-latency request.
    pub aimd_add_rps: f64,
    /// Multiplicative decrease factor on 429/503 throttling or severe RTT spike (e.g. `0.5`).
    pub aimd_decrease_factor: f64,
    /// RTT threshold (ms) above which AIMD gently backs off before hard 429/503 hits.
    pub rtt_high_watermark_ms: u64,
    /// Optional sliding 60-second byte budget across PUT+GET traffic to prevent runaway cloud bills.
    pub max_bytes_per_minute: Option<u64>,
}

impl Default for DynamicRateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_rps: 16.0,
            min_rps: 2.0,
            max_rps: 32.0,
            aimd_add_rps: 1.0,
            aimd_decrease_factor: 0.5,
            rtt_high_watermark_ms: 800,
            max_bytes_per_minute: Some(32 * 1024 * 1024),
        }
    }
}

impl DynamicRateConfig {
    pub fn unlimited() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

/// Snapshot of live dynamic rate controller telemetry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RateTelemetry {
    pub current_rps: f64,
    pub bytes_last_minute: u64,
    pub total_requests: u64,
    pub total_bytes: u64,
    pub throttle_events: u64,
}

struct RateState {
    current_rps: f64,
    next_slot: Instant,
    cooldown_until: Option<Instant>,
    byte_window: VecDeque<(Instant, u64)>,
    window_bytes: u64,
    total_requests: u64,
    total_bytes: u64,
    throttle_events: u64,
}

/// Per-bucket dynamic AIMD request rate limiter & sliding-window bandwidth cost guard.
#[derive(Clone)]
pub struct DynamicRateController {
    cfg: DynamicRateConfig,
    state: Arc<Mutex<RateState>>,
}

impl DynamicRateController {
    pub fn new(cfg: DynamicRateConfig) -> Self {
        let initial = cfg
            .initial_rps
            .clamp(cfg.min_rps.max(0.2), cfg.max_rps.max(0.2));
        Self {
            cfg,
            state: Arc::new(Mutex::new(RateState {
                current_rps: initial,
                next_slot: Instant::now(),
                cooldown_until: None,
                byte_window: VecDeque::new(),
                window_bytes: 0,
                total_requests: 0,
                total_bytes: 0,
                throttle_events: 0,
            })),
        }
    }

    pub fn config(&self) -> &DynamicRateConfig {
        &self.cfg
    }

    /// Acquire permission to issue an S3 HTTP request carrying `estimated_bytes`, sleeping cleanly
    /// if the dynamic AIMD rate or 60-second byte budget requires smoothing.
    pub async fn acquire(&self, estimated_bytes: u64) {
        if !self.cfg.enabled {
            return;
        }
        loop {
            let sleep_for = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                prune_window(&mut st, now);

                // 1. Honor explicit Retry-After / throttle cooldown first.
                if let Some(until) = st.cooldown_until {
                    if until > now {
                        Some(until - now)
                    } else {
                        st.cooldown_until = None;
                        None
                    }
                } else if let Some(limit) = self.cfg.max_bytes_per_minute
                    && st.window_bytes.saturating_add(estimated_bytes) > limit
                    && !st.byte_window.is_empty()
                {
                    // 2. Smoothly wait until the oldest traffic entry ages out of the 60s window.
                    let oldest = st.byte_window.front().unwrap().0;
                    let expires = oldest + Duration::from_secs(60);
                    Some(
                        expires
                            .saturating_duration_since(now)
                            .clamp(Duration::from_millis(25), Duration::from_secs(5)),
                    )
                } else {
                    // 3. Reserve the next AIMD-paced request slot.
                    let interval = Duration::from_secs_f64(1.0 / st.current_rps.max(0.2));
                    if st.next_slot > now {
                        let wait = st.next_slot - now;
                        st.next_slot += interval;
                        // We reserved our future slot; sleep once and proceed immediately.
                        st.total_requests += 1;
                        drop(st);
                        tokio::time::sleep(wait).await;
                        return;
                    } else {
                        st.next_slot = now + interval;
                        st.total_requests += 1;
                        return;
                    }
                }
            };

            if let Some(delay) = sleep_for {
                tokio::time::sleep(delay).await;
            }
        }
    }

    /// Record a completed healthy S3 request (`2xx`/`304`/`404`) and apply AIMD feedback.
    pub async fn record_success(&self, rtt: Duration, transferred_bytes: u64) {
        let mut st = self.state.lock().await;
        let now = Instant::now();
        prune_window(&mut st, now);
        if transferred_bytes > 0 {
            st.byte_window.push_back((now, transferred_bytes));
            st.window_bytes = st.window_bytes.saturating_add(transferred_bytes);
            st.total_bytes = st.total_bytes.saturating_add(transferred_bytes);
        }
        if !self.cfg.enabled {
            return;
        }
        if rtt.as_millis() as u64 > self.cfg.rtt_high_watermark_ms {
            // Gentle pre-emptive slowdown before hitting hard S3 503 SlowDown.
            st.current_rps = (st.current_rps * 0.85).max(self.cfg.min_rps);
        } else {
            // Additive increase on healthy low-latency requests.
            st.current_rps = (st.current_rps + self.cfg.aimd_add_rps).min(self.cfg.max_rps);
        }
    }

    /// Record an S3 throttling response (`429 TooManyRequests` / `503 SlowDown`) and apply
    /// multiplicative decrease + `Retry-After` cooldown.
    pub async fn record_throttle(&self, retry_after: Option<Duration>) {
        let mut st = self.state.lock().await;
        st.throttle_events += 1;
        if !self.cfg.enabled {
            return;
        }
        let factor = self.cfg.aimd_decrease_factor.clamp(0.1, 0.9);
        st.current_rps = (st.current_rps * factor).max(self.cfg.min_rps);
        let cooldown = retry_after.unwrap_or(Duration::from_millis(500));
        let target = Instant::now() + cooldown;
        st.cooldown_until = Some(match st.cooldown_until {
            Some(prev) => prev.max(target),
            None => target,
        });
    }

    pub async fn telemetry(&self) -> RateTelemetry {
        let mut st = self.state.lock().await;
        prune_window(&mut st, Instant::now());
        RateTelemetry {
            current_rps: st.current_rps,
            bytes_last_minute: st.window_bytes,
            total_requests: st.total_requests,
            total_bytes: st.total_bytes,
            throttle_events: st.throttle_events,
        }
    }
}

fn prune_window(st: &mut RateState, now: Instant) {
    let cutoff = now.checked_sub(Duration::from_secs(60));
    if let Some(cut) = cutoff {
        while let Some(&(ts, bytes)) = st.byte_window.front() {
            if ts <= cut {
                st.byte_window.pop_front();
                st.window_bytes = st.window_bytes.saturating_sub(bytes);
            } else {
                break;
            }
        }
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

    #[tokio::test]
    async fn dynamic_aimd_controller_scales_up_on_success_and_halves_on_throttle() {
        let ctrl = DynamicRateController::new(DynamicRateConfig {
            enabled: true,
            initial_rps: 20.0,
            min_rps: 2.0,
            max_rps: 40.0,
            aimd_add_rps: 2.0,
            aimd_decrease_factor: 0.5,
            rtt_high_watermark_ms: 500,
            max_bytes_per_minute: Some(10 * 1024 * 1024),
        });

        // Healthy fast responses scale RPS upward
        ctrl.record_success(Duration::from_millis(40), 4096).await;
        ctrl.record_success(Duration::from_millis(50), 4096).await;
        let t1 = ctrl.telemetry().await;
        assert!((t1.current_rps - 24.0).abs() < 1e-6);
        assert_eq!(t1.bytes_last_minute, 8192);

        // 429/503 throttle immediately halves RPS
        ctrl.record_throttle(Some(Duration::from_millis(1))).await;
        let t2 = ctrl.telemetry().await;
        assert!((t2.current_rps - 12.0).abs() < 1e-6);
        assert_eq!(t2.throttle_events, 1);

        // High RTT gently backs off
        ctrl.record_success(Duration::from_millis(800), 1024).await;
        let t3 = ctrl.telemetry().await;
        assert!(t3.current_rps < t2.current_rps);
    }
}

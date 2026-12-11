//! Operation Modes (`OperationMode`) — explicit Security/Stealth vs Performance/Cost trade-offs.
//!
//! Each mode bundles shard geometry, padding quantum, Reed-Solomon redundancy, decoy cover-read
//! behavior, concurrency pacing, and dynamic AIMD rate/cost guardrails into one ergonomic preset,
//! while still permitting granular CLI/config overrides.

use crate::pacing::{DynamicRateConfig, PacingConfig, PacingProfile};
use crate::shard::ShardGeometry;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// High-level operating mode selecting the security/stealth vs performance/cost trade-off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperationMode {
    /// Maximum stealth & traffic-analysis resistance:
    /// `8 real + 4 decoy`, 16 KiB uniform padding, low concurrency (2), high jitter,
    /// full decoy cover reads, and conservative AIMD rate + cost caps.
    Ghost,
    /// Default balanced mode:
    /// `8 real + 4 decoy`, 4 KiB padding, moderate concurrency (4), balanced jitter,
    /// full decoy cover reads, and adaptive AIMD rate control.
    #[default]
    Balanced,
    /// Multi-cloud high-availability mode:
    /// `8 real + 4 RS parity + 4 decoy` (16 shards), 4 KiB padding, full decoy cover reads,
    /// survives complete loss of an entire cloud bucket in a 3-cloud setup.
    Resilient,
    /// Low-latency & cost-saving mode (best for interactive tunnels & paid egress clouds):
    /// `8 real + 4 decoy`, minimal 256 B quantum (>90% less padding overhead on small frames),
    /// skips decoy GETs (-33% egress), higher concurrency (6), minimal jitter, high-ceiling AIMD.
    Turbo,
}

/// Complete resolved bundle derived from an [`OperationMode`].
#[derive(Debug, Clone)]
pub struct ModeBundle {
    pub mode: OperationMode,
    pub geometry: ShardGeometry,
    pub pacing_profile: PacingProfile,
    pub pacing: PacingConfig,
    pub rate: DynamicRateConfig,
}

impl OperationMode {
    pub const ALL: [OperationMode; 4] = [
        OperationMode::Ghost,
        OperationMode::Balanced,
        OperationMode::Resilient,
        OperationMode::Turbo,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ghost => "ghost",
            Self::Balanced => "balanced",
            Self::Resilient => "resilient",
            Self::Turbo => "turbo",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ghost" | "stealth" | "max-security" => Ok(Self::Ghost),
            "balanced" | "default" => Ok(Self::Balanced),
            "resilient" | "ha" | "multicloud" | "rs" => Ok(Self::Resilient),
            "turbo" | "fast" | "performance" | "perf" | "economy" => Ok(Self::Turbo),
            other => {
                bail!("unknown mode '{other}'; expected one of: ghost, balanced, resilient, turbo")
            }
        }
    }

    pub fn resolve(self) -> ModeBundle {
        match self {
            Self::Ghost => ModeBundle {
                mode: self,
                geometry: ShardGeometry {
                    real_shards: 8,
                    rs_parity_shards: 0,
                    decoy_shards: 4,
                    stripe_size: 64,
                    min_shard_quantum: 16 * 1024,
                },
                pacing_profile: PacingProfile::Stealth,
                pacing: PacingProfile::Stealth.into_config(),
                rate: DynamicRateConfig {
                    enabled: true,
                    initial_rps: 4.0,
                    min_rps: 1.0,
                    max_rps: 8.0,
                    aimd_add_rps: 0.25,
                    aimd_decrease_factor: 0.5,
                    rtt_high_watermark_ms: 900,
                    max_bytes_per_minute: Some(8 * 1024 * 1024), // 8 MiB/min egress/ingress guard
                },
            },
            Self::Balanced => ModeBundle {
                mode: self,
                geometry: ShardGeometry {
                    real_shards: 8,
                    rs_parity_shards: 0,
                    decoy_shards: 4,
                    stripe_size: 64,
                    min_shard_quantum: 4 * 1024,
                },
                pacing_profile: PacingProfile::Balanced,
                pacing: PacingProfile::Balanced.into_config(),
                rate: DynamicRateConfig {
                    enabled: true,
                    initial_rps: 16.0,
                    min_rps: 2.0,
                    max_rps: 32.0,
                    aimd_add_rps: 1.0,
                    aimd_decrease_factor: 0.5,
                    rtt_high_watermark_ms: 800,
                    max_bytes_per_minute: Some(32 * 1024 * 1024), // 32 MiB/min guard
                },
            },
            Self::Resilient => ModeBundle {
                mode: self,
                geometry: ShardGeometry {
                    real_shards: 8,
                    rs_parity_shards: 4,
                    decoy_shards: 4,
                    stripe_size: 64,
                    min_shard_quantum: 4 * 1024,
                },
                pacing_profile: PacingProfile::Balanced,
                pacing: PacingConfig {
                    max_concurrency: 4,
                    shard_jitter_min_ms: 10,
                    shard_jitter_max_ms: 50,
                    commit_settle_min_ms: 20,
                    commit_settle_max_ms: 60,
                    ..PacingProfile::Balanced.into_config()
                },
                rate: DynamicRateConfig {
                    enabled: true,
                    initial_rps: 20.0,
                    min_rps: 2.0,
                    max_rps: 40.0,
                    aimd_add_rps: 1.0,
                    aimd_decrease_factor: 0.5,
                    rtt_high_watermark_ms: 800,
                    max_bytes_per_minute: Some(64 * 1024 * 1024), // 64 MiB/min guard
                },
            },
            Self::Turbo => ModeBundle {
                mode: self,
                geometry: ShardGeometry {
                    real_shards: 8,
                    rs_parity_shards: 0,
                    decoy_shards: 4,
                    stripe_size: 64,
                    min_shard_quantum: 256,
                },
                pacing_profile: PacingProfile::Performance,
                pacing: PacingProfile::Performance.into_config(),
                rate: DynamicRateConfig {
                    enabled: true,
                    initial_rps: 48.0,
                    min_rps: 4.0,
                    max_rps: 96.0,
                    aimd_add_rps: 2.0,
                    aimd_decrease_factor: 0.5,
                    rtt_high_watermark_ms: 600,
                    max_bytes_per_minute: Some(128 * 1024 * 1024), // 128 MiB/min guard
                },
            },
        }
    }
}

/// Well-known S3-compatible cloud provider presets (defaulting to multi-cloud third-party S3!).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider {
    /// Cloudflare R2 — zero egress fees (`region = auto`, path-style).
    R2,
    /// Amazon S3 — virtual-host-style (`https://s3.<region>.amazonaws.com`).
    Aws,
    /// Aliyun OSS — virtual-host-style (`https://oss-<region>.aliyuncs.com`).
    Oss,
    /// Tencent Cloud COS — virtual-host-style (`https://cos.<region>.myqcloud.com`).
    Cos,
    /// Backblaze B2 — S3-compatible (`https://s3.<region>.backblazeb2.com`, path-style).
    B2,
    /// MinIO / S3-compatible custom endpoint (including optional self-hosted `shardveil-s3`).
    #[default]
    Custom,
}

impl CloudProvider {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "r2" | "cloudflare" | "cloudflare-r2" => Ok(Self::R2),
            "aws" | "s3" | "aws-s3" => Ok(Self::Aws),
            "oss" | "aliyun" | "alibaba" => Ok(Self::Oss),
            "cos" | "tencent" | "qcloud" => Ok(Self::Cos),
            "b2" | "backblaze" => Ok(Self::B2),
            "custom" | "minio" | "self-hosted" | "shardveil-s3" => Ok(Self::Custom),
            other => bail!(
                "unknown cloud provider '{other}'; expected one of: r2, aws, oss, cos, b2, custom"
            ),
        }
    }

    pub const fn default_region(self) -> &'static str {
        match self {
            Self::R2 => "auto",
            Self::Aws => "us-east-1",
            Self::Oss => "cn-hongkong",
            Self::Cos => "ap-singapore",
            Self::B2 => "us-west-004",
            Self::Custom => "us-east-1",
        }
    }

    pub const fn default_force_path_style(self) -> bool {
        match self {
            Self::Aws | Self::Oss | Self::Cos => false,
            Self::R2 | Self::B2 | Self::Custom => true,
        }
    }

    /// Synthesize the canonical endpoint URL for cloud providers that have deterministic regional endpoints.
    pub fn default_endpoint(self, region: &str) -> Option<String> {
        match self {
            Self::Aws => Some(format!("https://s3.{region}.amazonaws.com")),
            Self::Oss => Some(format!("https://oss-{region}.aliyuncs.com")),
            Self::Cos => Some(format!("https://cos.{region}.myqcloud.com")),
            Self::B2 => Some(format!("https://s3.{region}.backblazeb2.com")),
            Self::R2 | Self::Custom => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_reflect_clear_security_vs_performance_tradeoffs() {
        let ghost = OperationMode::Ghost.resolve();
        let balanced = OperationMode::Balanced.resolve();
        let resilient = OperationMode::Resilient.resolve();
        let turbo = OperationMode::Turbo.resolve();

        assert!(ghost.geometry.min_shard_quantum > balanced.geometry.min_shard_quantum);
        assert!(balanced.geometry.min_shard_quantum > turbo.geometry.min_shard_quantum);
        assert!(ghost.pacing.fetch_decoys);
        assert!(!turbo.pacing.fetch_decoys);
        assert_eq!(resilient.geometry.rs_parity_shards, 4);
        assert_eq!(resilient.geometry.shard_count(), 16);
        assert!(ghost.rate.initial_rps < balanced.rate.initial_rps);
        assert!(balanced.rate.initial_rps < turbo.rate.initial_rps);
    }

    #[test]
    fn cloud_provider_presets_resolve_endpoints_and_path_style() {
        assert!(!CloudProvider::Aws.default_force_path_style());
        assert_eq!(
            CloudProvider::Aws
                .default_endpoint("ap-northeast-1")
                .as_deref(),
            Some("https://s3.ap-northeast-1.amazonaws.com")
        );
        assert_eq!(CloudProvider::R2.default_region(), "auto");
        assert!(CloudProvider::R2.default_force_path_style());
        assert_eq!(
            CloudProvider::Oss
                .default_endpoint("cn-shanghai")
                .as_deref(),
            Some("https://oss-cn-shanghai.aliyuncs.com")
        );
    }
}

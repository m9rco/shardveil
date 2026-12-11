//! Persistent local identity, channel profiles (including multi-bucket & RS configs),
//! and `.idex` cursor store (`~/.config/shardveil` or `%APPDATA%\shardveil`).

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose};
use serde::{Deserialize, Serialize};
use shardveil_core::codebook::Codebook;
use shardveil_core::identity::{IdentityKeyPair, PublicIdentity};
use shardveil_core::idex::IdexMagic;
use shardveil_core::mode::{CloudProvider, EncryptionMode, OperationMode};
use shardveil_core::pacing::{DynamicRateConfig, PacingConfig, PacingProfile};
use shardveil_core::routing::{BucketRouter, BucketTarget, RoutingPolicy};
use shardveil_core::s3_client::{S3Client, S3Config};
use shardveil_core::shard::ShardGeometry;
use shardveil_core::transport::{ChannelOptions, ShardVeilChannel};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub master_seed_b64: String,
    pub public_line: String,
    pub fingerprint: String,
}

/// Secondary cloud S3 bucket attached to a channel for horizontal shard routing & `.idex` mirroring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtraBucketProfile {
    pub label: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_true")]
    pub mirror_idex: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelProfile {
    pub name: String,
    #[serde(default)]
    pub provider: CloudProvider,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    pub channel_id: String,
    #[serde(default)]
    pub namespace: String,
    pub peer_identity: String,
    pub peer_pin: String,
    #[serde(default)]
    pub psk_b64: Option<String>,
    #[serde(default)]
    pub codebook_path: Option<String>,
    #[serde(default)]
    pub mode: OperationMode,
    #[serde(default)]
    pub encryption: EncryptionMode,
    #[serde(default = "default_real")]
    pub real_shards: u16,
    #[serde(default)]
    pub rs_parity_shards: u16,
    #[serde(default = "default_decoy")]
    pub decoy_shards: u16,
    #[serde(default = "default_stripe")]
    pub stripe_size: usize,
    #[serde(default = "default_quantum")]
    pub min_shard_quantum: usize,
    #[serde(default)]
    pub idex_magic: Option<IdexMagic>,
    #[serde(default = "default_pacing")]
    pub pacing: PacingProfile,
    #[serde(default)]
    pub max_rps: Option<f64>,
    #[serde(default)]
    pub max_mb_per_min: Option<u64>,
    #[serde(default)]
    pub routing_policy: RoutingPolicy,
    #[serde(default)]
    pub extra_buckets: Vec<ExtraBucketProfile>,
    #[serde(default = "default_true")]
    pub prune_old_epochs: bool,
}

fn default_true() -> bool {
    true
}
fn default_weight() -> u32 {
    1
}
fn default_real() -> u16 {
    1
}
fn default_decoy() -> u16 {
    0
}
fn default_stripe() -> usize {
    16
}
fn default_quantum() -> usize {
    0
}
fn default_pacing() -> PacingProfile {
    PacingProfile::Performance
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelCursor {
    pub last_epoch: u64,
    pub last_etag: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ChannelsFile {
    channels: BTreeMap<String, ChannelProfile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CursorsFile {
    cursors: BTreeMap<String, ChannelCursor>,
}

pub fn config_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("SHARDVEIL_CONFIG_DIR")
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom));
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return Ok(PathBuf::from(appdata).join("shardveil"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("shardveil"));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .context("cannot determine home directory; set SHARDVEIL_CONFIG_DIR")?;
    Ok(PathBuf::from(home).join(".config").join("shardveil"))
}

pub fn ensure_config_dir() -> Result<PathBuf> {
    let dir = config_dir()?;
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn load_or_create_identity(force_new: bool, seed_b64: Option<&str>) -> Result<IdentityKeyPair> {
    let dir = ensure_config_dir()?;
    let path = dir.join("identity.json");

    if !force_new && seed_b64.is_none() && path.exists() {
        return load_identity();
    }

    let kp = match seed_b64 {
        Some(s) => IdentityKeyPair::from_master_seed_b64(s)?,
        None => IdentityKeyPair::generate(),
    };
    let stored = StoredIdentity {
        master_seed_b64: kp.master_seed_b64(),
        public_line: kp.public_line(),
        fingerprint: kp.fingerprint(),
    };
    write_secret_json(&path, &stored)?;
    Ok(kp)
}

pub fn load_identity() -> Result<IdentityKeyPair> {
    let path = config_dir()?.join("identity.json");
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "identity not found at {}; run `shardveil init` first",
            path.display()
        )
    })?;
    let stored: StoredIdentity = serde_json::from_str(&raw).context("parse identity.json")?;
    IdentityKeyPair::from_master_seed_b64(&stored.master_seed_b64)
}

pub fn list_channels() -> Result<Vec<ChannelProfile>> {
    let file = load_channels_file()?;
    Ok(file.channels.into_values().collect())
}

pub fn load_channel(name: &str) -> Result<ChannelProfile> {
    let file = load_channels_file()?;
    file.channels
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow!("channel '{name}' not found; add it with `shardveil channel add`"))
}

pub fn save_channel(profile: ChannelProfile) -> Result<()> {
    let dir = ensure_config_dir()?;
    let mut file = load_channels_file().unwrap_or_default();
    file.channels.insert(profile.name.clone(), profile);
    write_secret_json(&dir.join("channels.json"), &file)
}

pub fn load_cursor(channel_name: &str) -> Result<ChannelCursor> {
    let path = config_dir()?.join("cursors.json");
    if !path.exists() {
        return Ok(ChannelCursor::default());
    }
    let raw = std::fs::read_to_string(&path)?;
    let file: CursorsFile = serde_json::from_str(&raw).unwrap_or_default();
    Ok(file.cursors.get(channel_name).cloned().unwrap_or_default())
}

pub fn save_cursor(channel_name: &str, cursor: ChannelCursor) -> Result<()> {
    let dir = ensure_config_dir()?;
    let path = dir.join("cursors.json");
    let mut file: CursorsFile = if path.exists() {
        serde_json::from_str(&std::fs::read_to_string(&path)?).unwrap_or_default()
    } else {
        CursorsFile::default()
    };
    file.cursors.insert(channel_name.to_string(), cursor);
    write_secret_json(&path, &file)
}

/// Runtime overrides applied when opening a saved `ChannelProfile`.
#[derive(Debug, Clone, Default)]
pub struct ChannelOpenOverrides {
    pub namespace: Option<String>,
    pub magic: Option<IdexMagic>,
    pub pacing: Option<PacingConfig>,
    pub mode: Option<OperationMode>,
    pub encryption: Option<EncryptionMode>,
    pub real_shards: Option<u16>,
    pub rs_parity_shards: Option<u16>,
    pub decoy_shards: Option<u16>,
}

/// Construct a live single- or multi-bucket `ShardVeilChannel` from a saved `ChannelProfile`.
pub fn open_channel_from_profile(
    profile: &ChannelProfile,
    local: IdentityKeyPair,
    overrides: ChannelOpenOverrides,
) -> Result<ShardVeilChannel> {
    let peer = PublicIdentity::from_line(&profile.peer_identity)?;
    peer.verify_fingerprint(&profile.peer_pin)?;

    let psk = match &profile.psk_b64 {
        Some(b64) if !b64.is_empty() => Some(
            general_purpose::STANDARD
                .decode(b64.trim())
                .context("invalid base64 PSK")?,
        ),
        _ => None,
    };

    let codebook = match &profile.codebook_path {
        Some(p) if !p.is_empty() => {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("read custom codebook at '{p}'"))?;
            Arc::new(Codebook::from_json(&text)?)
        }
        _ => Arc::new(Codebook::builtin()),
    };

    let effective_mode = overrides.mode.unwrap_or(profile.mode);
    let mode_bundle = effective_mode.resolve();
    let mut rate_cfg: DynamicRateConfig = mode_bundle.rate;
    if let Some(max_rps) = profile.max_rps {
        rate_cfg.max_rps = max_rps.max(0.5);
        rate_cfg.initial_rps = rate_cfg.initial_rps.min(rate_cfg.max_rps);
        rate_cfg.min_rps = rate_cfg.min_rps.min(rate_cfg.max_rps);
    }
    if let Some(mb_per_min) = profile.max_mb_per_min {
        rate_cfg.max_bytes_per_minute = if mb_per_min == 0 {
            None
        } else {
            Some(mb_per_min.saturating_mul(1024 * 1024))
        };
    }

    let primary_s3 = S3Client::with_rate_config(
        S3Config {
            endpoint: profile.endpoint.clone(),
            bucket: profile.bucket.clone(),
            region: profile.region.clone(),
            access_key: profile.access_key.clone(),
            secret_key: profile.secret_key.clone(),
            force_path_style: profile.force_path_style,
            multipart_threshold: 5 * 1024 * 1024,
            multipart_part_size: 5 * 1024 * 1024,
        },
        rate_cfg.clone(),
    )?;

    let mut targets = vec![BucketTarget {
        name: format!("primary:{}", profile.bucket),
        s3: primary_s3,
        weight: 1,
        mirror_idex: true,
    }];

    for eb in &profile.extra_buckets {
        let s3 = S3Client::with_rate_config(
            S3Config {
                endpoint: eb.endpoint.clone(),
                bucket: eb.bucket.clone(),
                region: eb.region.clone(),
                access_key: eb.access_key.clone(),
                secret_key: eb.secret_key.clone(),
                force_path_style: eb.force_path_style,
                multipart_threshold: 5 * 1024 * 1024,
                multipart_part_size: 5 * 1024 * 1024,
            },
            rate_cfg.clone(),
        )?;
        targets.push(BucketTarget {
            name: eb.label.clone(),
            s3,
            weight: eb.weight.max(1),
            mirror_idex: eb.mirror_idex,
        });
    }

    let router = BucketRouter::new(targets, profile.routing_policy)?;

    let ns = overrides
        .namespace
        .unwrap_or_else(|| profile.namespace.clone());
    let mut opts = ChannelOptions::new(&profile.channel_id, ns);
    opts.psk = psk;
    opts.codebook = codebook;
    opts.encryption = overrides.encryption.unwrap_or(profile.encryption);
    let mut geom = if overrides.mode.is_some() {
        mode_bundle.geometry
    } else {
        ShardGeometry {
            real_shards: profile.real_shards,
            rs_parity_shards: profile.rs_parity_shards,
            decoy_shards: profile.decoy_shards,
            stripe_size: profile.stripe_size,
            min_shard_quantum: profile.min_shard_quantum,
        }
    };
    if let Some(r) = overrides.real_shards {
        geom.real_shards = r;
    }
    if let Some(p) = overrides.rs_parity_shards {
        geom.rs_parity_shards = p;
    }
    if let Some(d) = overrides.decoy_shards {
        geom.decoy_shards = d;
    }
    opts.geometry = geom;
    opts.idex_magic = overrides.magic.or(profile.idex_magic);
    opts.pacing = overrides.pacing.unwrap_or_else(|| {
        if overrides.mode.is_some() {
            mode_bundle.pacing
        } else {
            profile.pacing.into_config()
        }
    });
    opts.prune_old_epochs = profile.prune_old_epochs;

    ShardVeilChannel::new_multi_bucket(router, local, peer, opts)
}

fn load_channels_file() -> Result<ChannelsFile> {
    let path = config_dir()?.join("channels.json");
    if !path.exists() {
        return Ok(ChannelsFile::default());
    }
    let raw = std::fs::read_to_string(&path)?;
    serde_json::from_str(&raw).context("parse channels.json")
}

fn write_secret_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let body = serde_json::to_string_pretty(value)?;
    std::fs::write(path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

//! `shardveil` — End-to-End Encrypted Covert S3 Communication & Tunnel CLI / Daemon.

use shardveil_agent::{config, desktop_ui, proxy, ss_ws, tunnel};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use config::{
    ChannelOpenOverrides, ChannelProfile, ExtraBucketProfile, list_channels, load_channel,
    load_cursor, load_identity, load_or_create_identity, open_channel_from_profile, save_channel,
    save_cursor,
};
use shardveil_core::codebook::Codebook;
use shardveil_core::identity::{ChannelPairingUri, PublicIdentity};
use shardveil_core::idex::{EXT_TAG_MIGRATION_NOTE, IdexExtensionTlv, IdexMagic};
use shardveil_core::mode::{CloudProvider, EncryptionMode, OperationMode};
use shardveil_core::pacing::{PacingConfig, PacingProfile};
use shardveil_core::routing::RoutingPolicy;
use shardveil_core::u5sv1::MessageKind;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "shardveil",
    version,
    about = "End-to-end covert encrypted communication & TCP tunnel over S3 (U5SV1 + AONT + Codebook + 8+4 Shards + 5-Magic .idex)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate (or import) the local Ed25519 + X25519 identity keypair.
    Init {
        /// Overwrite existing local identity.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Optional deterministic 32-byte base64 master seed (useful for recovery / CI).
        #[arg(long)]
        seed_b64: Option<String>,
    },

    /// Display the local SHA-256 identity fingerprint and shareable public identity line.
    Fingerprint,

    /// Manage paired S3 channels.
    Channel {
        #[command(subcommand)]
        action: ChannelAction,
    },

    /// Send a text message or file over a configured S3 channel.
    Send {
        /// Configured channel name.
        channel: String,
        /// Plaintext message body (omit when using --file).
        message: Option<String>,
        /// Send a file instead of a text message.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Override .idex 5-byte magic header (U5SV1, IDEX1, IDX5A, SV5MP, U5S2C).
        #[arg(long)]
        magic: Option<String>,
        /// Override operation mode (direct, lite, turbo, balanced, resilient, ghost).
        #[arg(long)]
        mode: Option<String>,
        /// Override real shard count (>= 1; 1 = no sharding).
        #[arg(long)]
        real_shards: Option<u16>,
        /// Override Reed-Solomon parity shard count (>= 0).
        #[arg(long)]
        rs_parity: Option<u16>,
        /// Override decoy shard count (>= 0).
        #[arg(long)]
        decoy_shards: Option<u16>,
        /// Override encryption mode (u5sv1, none — use `none` only on private-ACL buckets).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Override concurrency pacing profile (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
        /// Optional migration note TLV (attached when using U5S2C magic).
        #[arg(long)]
        note: Option<String>,
        /// Emit structured JSON receipt.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Fetch and decode all unread commits from a channel's `.idex` pointer.
    Recv {
        /// Configured channel name.
        channel: String,
        /// Override starting epoch (default: persisted local cursor).
        #[arg(long)]
        from_epoch: Option<u64>,
        /// Directory where received files (`MessageKind::File`) are saved.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Override operation mode (direct, lite, turbo, balanced, resilient, ghost).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption policy (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Override pacing profile (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
        /// Emit JSON lines.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Continuously watch a channel with adaptive jittered backoff and print/save incoming messages.
    Watch {
        /// Configured channel name.
        channel: String,
        /// Directory where received files are saved.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Override operation mode (direct, lite, turbo, balanced, resilient, ghost).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption policy (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Override pacing profile (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
        /// Emit JSON lines.
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Inspect and authenticate the live `.idex` atomic pointer on S3.
    Inspect {
        /// Configured channel name.
        channel: String,
    },

    /// Inspect, export, or generate custom hybrid assembly codebooks.
    Codebook {
        #[command(subcommand)]
        action: CodebookAction,
    },

    /// Run a TCP-over-S3 tunnel exit server (polls `<ns>/c2s`, replies on `<ns>/s2c`).
    TunnelServer {
        /// Configured channel name.
        channel: String,
        /// Local TCP target to forward to (e.g. `127.0.0.1:22`).
        #[arg(long)]
        target: String,
        /// Operation mode override (direct, lite, turbo, balanced, resilient, ghost; defaults to channel profile).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption mode (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Pacing profile override (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
    },

    /// Run a TCP-over-S3 tunnel entry listener (sends on `<ns>/c2s`, polls `<ns>/s2c`).
    TunnelClient {
        /// Configured channel name.
        channel: String,
        /// Local listen address (e.g. `127.0.0.1:10022`).
        #[arg(long, default_value = "127.0.0.1:10022")]
        listen: SocketAddr,
        /// Operation mode override (direct, lite, turbo, balanced, resilient, ghost; defaults to channel profile).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption mode (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Pacing profile override (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
    },

    /// Run a traffic proxy exit server (SOCKS5 + HTTP/HTTPS exit over `<ns>/proxy-c2s` & `proxy-s2c`).
    ProxyServer {
        /// Configured channel name.
        channel: String,
        /// Operation mode override (direct, lite, turbo, balanced, resilient, ghost; defaults to channel profile).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption mode (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Pacing profile override (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
        /// Block connections to private, loopback, link-local, and multicast IPs (SSRF guard).
        #[arg(long, default_value_t = false)]
        block_private: bool,
        /// Optional repeatable host/domain allowlist (exact match or `*.example.com`).
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Optional repeatable host/domain denylist (exact match or `*.internal`).
        #[arg(long = "deny-host")]
        deny_hosts: Vec<String>,
        /// Outbound TCP dial timeout in seconds.
        #[arg(long, default_value_t = 15)]
        connect_timeout_secs: u64,
    },

    /// Run a local mixed SOCKS5 + HTTP/HTTPS traffic proxy listener (`127.0.0.1:10808`).
    /// Supports S3 channels (`<channel>`), Entry 1B (`--cf-worker`), and Entry 1C Shadowsocks-over-WS (`--ss-ws`).
    ProxyClient {
        /// Configured S3 channel name (omit when using `--cf-worker` or `--ss-ws`).
        channel: Option<String>,
        /// Cloudflare Worker Entry 1B WebSocket endpoint (e.g. `wss://sv.example.com/ws`).
        #[arg(long = "cf-worker")]
        cf_worker: Option<String>,
        /// Bearer token for `--cf-worker` authentication (or set `SHARDVEIL_WORKER_TOKEN`).
        #[arg(long = "worker-token", env = "SHARDVEIL_WORKER_TOKEN")]
        worker_token: Option<String>,
        /// Standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket endpoint (e.g. `wss://sv.example.com/ss`).
        #[arg(long = "ss-ws")]
        ss_ws: Option<String>,
        /// Password for `--ss-ws` (or set `SHARDVEIL_SS_PASSWORD`).
        #[arg(long = "ss-password", env = "SHARDVEIL_SS_PASSWORD")]
        ss_password: Option<String>,
        /// Local mixed proxy listen address (auto-detects SOCKS5 & HTTP/HTTPS CONNECT).
        #[arg(long, default_value = "127.0.0.1:10808")]
        listen: SocketAddr,
        /// Optional local proxy authentication (`<username>:<password>` for SOCKS5 & HTTP Basic).
        #[arg(long)]
        auth: Option<String>,
        /// Operation mode override (direct, lite, turbo, balanced, resilient, ghost; defaults to channel profile).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption mode (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Pacing profile override (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
    },

    /// Export standard Shadowsocks-over-WebSocket (`ss://` SIP002/SIP003, Clash YAML, Sing-box JSON)
    /// configs for iOS (Shadowrocket/Stash/Surge), macOS (Clash Verge), and Windows (v2rayN).
    SsExport {
        /// Shadowsocks-over-WS endpoint (e.g. `wss://sv.example.com/ss` or `https://sv.example.com`).
        #[arg(long = "ss-ws")]
        ss_ws: String,
        /// Shadowsocks AEAD (`aes-256-gcm`) password (or set `SHARDVEIL_SS_PASSWORD`).
        #[arg(long = "ss-password", env = "SHARDVEIL_SS_PASSWORD")]
        ss_password: String,
        /// Profile display name / node tag.
        #[arg(long, default_value = "ShardVeil-CF")]
        tag: String,
        /// Output format (`all`, `uri`, `clash`, `singbox`, `json`).
        #[arg(long, default_value = "all")]
        format: String,
    },

    /// Run a self-hosted standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`v2ray-plugin`) exit server.
    /// Pair with Caddy/Nginx TLS for `wss://<domain>/ss`, compatible with `shardveil-desktop`, Shadowrocket, Clash, and v2rayN.
    SsServer {
        /// Local listen address (e.g. `0.0.0.0:8443` or `127.0.0.1:8443` behind Caddy/Nginx).
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: SocketAddr,
        /// WebSocket upgrade path (default `/ss`).
        #[arg(long, default_value = "/ss")]
        path: String,
        /// Shadowsocks AEAD (`aes-256-gcm`) password (or set `SHARDVEIL_SS_PASSWORD`).
        #[arg(long = "ss-password", env = "SHARDVEIL_SS_PASSWORD")]
        ss_password: String,
        /// Block connections to private, loopback, link-local, and multicast IPs (SSRF guard).
        #[arg(long, default_value_t = false)]
        block_private: bool,
        /// Optional repeatable host/domain allowlist (exact match or `*.example.com`).
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Optional repeatable host/domain denylist (exact match or `*.internal`).
        #[arg(long = "deny-host")]
        deny_hosts: Vec<String>,
        /// Outbound TCP dial timeout in seconds.
        #[arg(long, default_value_t = 15)]
        connect_timeout_secs: u64,
    },

    /// Launch the cross-platform embedded Desktop Proxy Control Panel (`http://127.0.0.1:10888`).
    Ui {
        /// Local control panel listen address.
        #[arg(long, default_value = "127.0.0.1:10888")]
        ui_listen: SocketAddr,
        /// Do not auto-open the system browser on startup.
        #[arg(long, default_value_t = false)]
        no_browser: bool,
        /// Auto-start the saved proxy profile on startup.
        #[arg(long, default_value_t = false)]
        auto_connect: bool,
    },

    /// Benchmark round-trip latency and dynamic rate telemetry for a configured channel.
    Bench {
        /// Configured channel name.
        channel: String,
        /// Payload bytes per round.
        #[arg(long, default_value_t = 4096)]
        size: usize,
        /// Number of round-trips to measure.
        #[arg(long, default_value_t = 5)]
        rounds: usize,
        /// Operation mode override (direct, lite, turbo, balanced, resilient, ghost).
        #[arg(long)]
        mode: Option<String>,
        /// Override encryption mode (u5sv1, none).
        #[arg(long)]
        encryption: Option<String>,
        /// Shorthand for `--encryption none` (private-ACL buckets only).
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Pacing profile override (stealth, balanced, performance).
        #[arg(long)]
        pacing: Option<String>,
    },

    /// Generate a native OS background service config (macOS LaunchAgent, Linux systemd --user, or Windows WinSW XML).
    #[command(alias = "install-launchagent")]
    InstallService {
        /// Configured channel name.
        channel: String,
        /// If set, runs `tunnel-server --target <addr>` instead of `watch`.
        #[arg(long)]
        tunnel_target: Option<String>,
        /// If set, runs `proxy-server` (SOCKS5 + HTTP/HTTPS exit node) instead of `watch`.
        #[arg(long, default_value_t = false)]
        proxy_server: bool,
    },

    /// Print the security/stealth vs performance/cost trade-off matrix for all operation modes.
    Modes,

    /// Generate shell completion scripts for `shardveil` (bash, zsh, fish, powershell, elvish).
    Completions {
        /// Target shell.
        shell: Shell,
        /// Optional output file path (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Args)]
struct ChannelAddArgs {
    /// Local profile name for this channel.
    name: String,
    /// Import coordinates & pinned peer key from a `shardveil://channel?...` pairing URI.
    #[arg(long)]
    uri: Option<String>,
    /// Cloud S3 provider preset (r2, aws, oss, cos, b2, custom).
    #[arg(long, default_value = "custom")]
    provider: String,
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    bucket: Option<String>,
    /// Cloud region (auto-defaults per --provider, e.g. `auto` for R2, `us-east-1` for AWS).
    #[arg(long)]
    region: Option<String>,
    #[arg(long, env = "SHARDVEIL_S3_ACCESS_KEY")]
    access_key: String,
    #[arg(long, env = "SHARDVEIL_S3_SECRET_KEY")]
    secret_key: String,
    /// Force virtual-host-style S3 URLs (`https://<bucket>.<host>`) overriding provider default.
    #[arg(long, default_value_t = false)]
    virtual_host_style: bool,
    /// Logical channel ID bound into KDFs & AEAD AADs (defaults to channel profile name).
    #[arg(long)]
    channel_id: Option<String>,
    /// S3 key namespace prefix (e.g. `prod/node-1`).
    #[arg(long, default_value = "")]
    namespace: String,
    /// Peer public identity string (`shardveil-v1 <base64>`).
    #[arg(long)]
    peer: Option<String>,
    /// Expected peer `SHA256:...` fingerprint (auto-computed if omitted with --peer).
    #[arg(long)]
    pin: Option<String>,
    /// Optional Pre-Shared Key (UTF-8 string or `base64:<val>`).
    #[arg(long)]
    psk: Option<String>,
    /// Optional path to a custom JSON codebook (uses built-in default dictionary if omitted).
    #[arg(long)]
    codebook: Option<String>,
    /// Security vs performance operation mode (direct [default, 1+0+0], lite [2+0+1], turbo, balanced, resilient, ghost).
    #[arg(long, default_value = "direct")]
    mode: String,
    /// Payload & `.idex` encryption mode (u5sv1 [default], none — use `none` only on private-ACL buckets).
    #[arg(long, default_value = "u5sv1")]
    encryption: String,
    /// Shorthand for `--encryption none` (disable application-layer encryption on private-ACL buckets).
    #[arg(long, default_value_t = false)]
    no_encrypt: bool,
    /// Number of real shards (>= 1; defaults from --mode: direct=1, lite=2, balanced/turbo/resilient/ghost=8).
    #[arg(long)]
    real_shards: Option<u16>,
    /// Optional Reed-Solomon GF(2^8) parity shards (defaults from --mode; resilient = 4, others = 0).
    #[arg(long)]
    rs_parity: Option<u16>,
    /// Number of decoy shards (>= 0; defaults from --mode: direct=0, lite=1, balanced/turbo/resilient/ghost=4).
    #[arg(long)]
    decoy_shards: Option<u16>,
    /// Stripe width in bytes (multiple of 16; defaults from --mode: direct=16, sharded modes=64).
    #[arg(long)]
    stripe_size: Option<usize>,
    /// Minimum uniform shard quantum in bytes (defaults from --mode: direct=0, lite/turbo=256, balanced=4096, ghost=16384).
    #[arg(long)]
    min_shard_quantum: Option<usize>,
    /// Preferred `.idex` 5-byte magic header (U5SV1, IDEX1, IDX5A, SV5MP, U5S2C).
    #[arg(long)]
    magic: Option<String>,
    /// Override pacing profile (stealth, balanced, performance; defaults from --mode).
    #[arg(long)]
    pacing: Option<String>,
    /// Dynamic AIMD maximum requests/sec ceiling per bucket (defaults from --mode).
    #[arg(long)]
    max_rps: Option<f64>,
    /// Sliding 60-second traffic budget cap in MiB/min per bucket (`0` = unlimited; defaults from --mode).
    #[arg(long)]
    max_mb_per_min: Option<u64>,
    /// Multi-bucket horizontal shard routing policy (keyed-spread, round-robin, weighted).
    #[arg(long, default_value = "keyed-spread")]
    routing: String,
    /// Automatically prune expired shard epochs outside the `.idex` ring window (now enabled by default).
    #[arg(long, default_value_t = false, hide = true)]
    prune_old_epochs: bool,
    /// Disable automatic pruning of expired shard epochs (by default shards outside the `.idex` ring are deleted to bound bucket size).
    #[arg(long, default_value_t = false)]
    keep_old_epochs: bool,
    /// Ensure target bucket exists on S3 immediately (`CreateBucket`).
    #[arg(long, default_value_t = false)]
    create_bucket: bool,
}

#[derive(Debug, clap::Args)]
struct AddBucketArgs {
    /// Existing channel profile name.
    channel: String,
    /// Unique label for this cloud bucket (e.g. `cf-r2`, `aws-us`, `oss-hk`).
    #[arg(long)]
    label: String,
    /// Cloud S3 provider preset (r2, aws, oss, cos, b2, custom).
    #[arg(long, default_value = "custom")]
    provider: String,
    /// S3 endpoint URL (optional for aws/oss/cos/b2 where regional endpoint is synthesized automatically).
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    bucket: String,
    /// Cloud region (defaults per --provider).
    #[arg(long)]
    region: Option<String>,
    #[arg(long)]
    access_key: String,
    #[arg(long)]
    secret_key: String,
    #[arg(long, default_value_t = false)]
    virtual_host_style: bool,
    /// Relative routing weight (used by `weighted` routing policy).
    #[arg(long, default_value_t = 1)]
    weight: u32,
    /// Disable `.idex` atomic pointer mirroring on this secondary bucket.
    #[arg(long, default_value_t = false)]
    no_mirror_idex: bool,
    /// Ensure this secondary bucket exists on S3 immediately (`CreateBucket`).
    #[arg(long, default_value_t = false)]
    create_bucket: bool,
}

#[derive(Debug, Subcommand)]
enum ChannelAction {
    /// Add or update a paired S3 channel (via explicit flags or `--uri shardveil://channel?...`).
    Add(Box<ChannelAddArgs>),

    /// Attach an additional cloud S3 bucket to an existing channel for multi-bucket horizontal shard routing.
    AddBucket(Box<AddBucketArgs>),

    /// Remove a secondary cloud S3 bucket from a channel by label.
    RemoveBucket {
        /// Existing channel profile name.
        channel: String,
        /// Secondary bucket label to remove.
        label: String,
    },

    /// Export a `shardveil://channel?...` pairing URI advertising YOUR local public identity & pin.
    Uri {
        /// Channel name.
        name: String,
    },

    /// List all configured channels.
    List,
}

#[derive(Debug, Subcommand)]
enum CodebookAction {
    /// Print built-in default codebook summary and SHA/BLAKE3 ID.
    Info {
        /// Optional path to inspect a custom codebook JSON file.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Export the built-in default hybrid assembly codebook to JSON.
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Generate a fresh randomized bijective codebook JSON file.
    Generate {
        #[arg(long)]
        name: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FilePayloadEnvelope {
    filename: String,
    size: usize,
    blake3: String,
    data_b64: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init { force, seed_b64 } => {
            let kp = load_or_create_identity(force, seed_b64.as_deref())?;
            println!("Fingerprint : {}", kp.fingerprint());
            println!("Public Line : {}", kp.public_line());
        }

        Commands::Fingerprint => {
            let kp = load_identity()?;
            println!("Fingerprint : {}", kp.fingerprint());
            println!("Public Line : {}", kp.public_line());
        }

        Commands::Channel { action } => handle_channel_cmd(action).await?,

        Commands::Send {
            channel,
            message,
            file,
            magic,
            mode,
            real_shards,
            rs_parity,
            decoy_shards,
            encryption,
            no_encrypt,
            pacing,
            note,
            json,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let magic_ov = magic.as_deref().map(IdexMagic::parse_name).transpose()?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let ch = open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: None,
                    magic: magic_ov,
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    real_shards,
                    rs_parity_shards: rs_parity,
                    decoy_shards,
                },
            )?;

            let (kind, body) = if let Some(path) = file {
                let raw = std::fs::read(&path)
                    .with_context(|| format!("read file '{}'", path.display()))?;
                let fname = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "payload.bin".to_string());
                let env = FilePayloadEnvelope {
                    filename: fname,
                    size: raw.len(),
                    blake3: hex::encode(blake3::hash(&raw).as_bytes()),
                    data_b64: general_purpose::STANDARD.encode(&raw),
                };
                (MessageKind::File, serde_json::to_vec(&env)?)
            } else if let Some(msg) = message {
                (MessageKind::Text, msg.into_bytes())
            } else {
                anyhow::bail!("provide either a message argument or --file <path>");
            };

            let exts = match note {
                Some(n) => vec![IdexExtensionTlv {
                    tag: EXT_TAG_MIGRATION_NOTE,
                    critical: false,
                    value: n.into_bytes(),
                }],
                None => Vec::new(),
            };

            let receipt = ch.send(kind, &body, exts).await?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "epoch": receipt.epoch,
                        "generation": receipt.generation,
                        "envelope_id": hex::encode(receipt.envelope_id),
                        "idex_magic": receipt.idex_magic.as_str(),
                        "idex_etag": receipt.idex_etag,
                        "encryption": receipt.encryption.as_str(),
                        "total_shards_sent": receipt.total_shards_sent,
                        "real_shards": receipt.real_shards,
                        "rs_parity_shards": receipt.rs_parity_shards,
                        "decoy_shards": receipt.decoy_shards,
                        "buckets_used": receipt.buckets_used,
                        "idex_mirrors_written": receipt.idex_mirrors_written,
                        "per_shard_bytes": receipt.per_shard_bytes,
                        "elapsed_ms": receipt.elapsed_ms,
                        "cas_retries": receipt.cas_retries,
                    })
                );
            } else {
                println!(
                    "Sent epoch={} magic={} enc={} shards={} ({} real + {} rs + {} decoy, {} B/shard) buckets={} idex_mirrors={} etag={} in {} ms",
                    receipt.epoch,
                    receipt.idex_magic.as_str(),
                    receipt.encryption.as_str(),
                    receipt.total_shards_sent,
                    receipt.real_shards,
                    receipt.rs_parity_shards,
                    receipt.decoy_shards,
                    receipt.per_shard_bytes,
                    receipt.buckets_used,
                    receipt.idex_mirrors_written,
                    receipt.idex_etag,
                    receipt.elapsed_ms
                );
            }
        }

        Commands::Recv {
            channel,
            from_epoch,
            out_dir,
            mode,
            encryption,
            no_encrypt,
            pacing,
            json,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let ch = open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?;
            let mut cursor = load_cursor(&channel)?;
            let start_epoch = from_epoch.unwrap_or(cursor.last_epoch);
            let etag_hint = if from_epoch.is_some() {
                None
            } else {
                cursor.last_etag.as_deref()
            };

            let (envelopes, new_epoch, new_etag, _) =
                ch.receive_since(start_epoch, etag_hint).await?;
            for env in &envelopes {
                emit_received_envelope(env, out_dir.as_deref(), json)?;
            }
            if new_epoch > cursor.last_epoch || new_etag != cursor.last_etag {
                cursor.last_epoch = new_epoch;
                cursor.last_etag = new_etag;
                save_cursor(&channel, cursor)?;
            }
            if envelopes.is_empty() && !json {
                eprintln!("No new epochs after #{start_epoch}.");
            }
        }

        Commands::Watch {
            channel,
            out_dir,
            mode,
            encryption,
            no_encrypt,
            pacing,
            json,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let ch = open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?;
            let mut cursor = load_cursor(&channel)?;
            let mut idle = 0u32;

            info!(channel = %channel, after_epoch = cursor.last_epoch, "Watching ShardVeil channel");
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    res = ch.receive_since(cursor.last_epoch, cursor.last_etag.as_deref()) => {
                        match res {
                            Ok((envelopes, new_epoch, new_etag, _)) => {
                                if envelopes.is_empty() {
                                    idle = idle.saturating_add(1);
                                } else {
                                    idle = 0;
                                    for env in &envelopes {
                                        emit_received_envelope(env, out_dir.as_deref(), json)?;
                                    }
                                    cursor.last_epoch = new_epoch;
                                    cursor.last_etag = new_etag;
                                    save_cursor(&channel, cursor.clone())?;
                                }
                            }
                            Err(e) => {
                                eprintln!("watch error: {e:#}");
                                idle = idle.saturating_add(1);
                            }
                        }
                        let delay = ch.options().pacing.sample_poll_delay(idle);
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }

        Commands::Inspect { channel } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let ch = open_channel_from_profile(&profile, kp, ChannelOpenOverrides::default())?;
            println!(
                "Mode / Rate     : {} | enc={} (AIMD max_rps={:.1}, budget={})",
                profile.mode.as_str(),
                profile.encryption.as_str(),
                ch.s3().rate_controller().config().max_rps,
                ch.s3()
                    .rate_controller()
                    .config()
                    .max_bytes_per_minute
                    .map(|b| format!("{} MiB/min", b / (1024 * 1024)))
                    .unwrap_or_else(|| "unlimited".into())
            );
            match ch.inspect_idex().await? {
                None => println!(
                    "Channel '{channel}' has no .idex pointer yet ({}).",
                    ch.idex_key()
                ),
                Some(insp) => {
                    let c = &insp.document.current;
                    println!(
                        "S3 Key          : {} (via {})",
                        insp.s3_key, insp.bucket_name
                    );
                    println!("ETag            : {}", insp.etag);
                    println!("Raw .idex Size  : {} bytes", insp.raw_bytes_len);
                    println!("5-Byte Magic    : {}", insp.magic.as_str());
                    println!("Encryption      : {}", c.encryption.as_str());
                    println!(
                        "Epoch / Gen     : {} / {}",
                        c.epoch, insp.document.generation
                    );
                    println!(
                        "Shard Geometry  : {} real + {} rs + {} decoy = {} (N-1), N={}, stripe={}B",
                        c.geometry.real_shards,
                        c.geometry.rs_parity_shards,
                        c.geometry.decoy_shards,
                        c.geometry.shard_count(),
                        c.geometry.total_objects_n(),
                        c.geometry.stripe_size
                    );
                    println!(
                        "Bucket Routing  : {} buckets ({:?})",
                        ch.router().bucket_count(),
                        ch.router().policy()
                    );
                    println!("Payload Length  : {} bytes", c.aont_len);
                    println!("Codebook ID     : {}", hex::encode(c.codebook_id));
                    println!(
                        "Prev .idex Hash : {}",
                        hex::encode(insp.document.prev_idex_hash)
                    );
                    println!("Shard Root Hash : {}", hex::encode(c.shard_root_hash));
                    println!(
                        "History Ring    : {} prior commits",
                        insp.document.history.len()
                    );
                    println!("TLV Extensions  : {}", insp.document.extensions.len());
                }
            }
        }

        Commands::Codebook { action } => match action {
            CodebookAction::Info { file } => {
                let cb = match file {
                    Some(p) => Codebook::from_json(&std::fs::read_to_string(&p)?)?,
                    None => Codebook::builtin(),
                };
                println!("Codebook Name   : {}", cb.name());
                println!("Codebook ID     : {}", cb.id_hex());
                println!("Version         : {}", cb.spec().version);
                println!(
                    "S-Box Pages     : {} bijective 256-byte pages",
                    cb.spec().sbox_pages.len()
                );
                println!("S3 Prefixes     : {}", cb.spec().prefixes.len());
                println!("MIME Extensions : {}", cb.spec().extensions.len());
                println!("Container Tags  : {}", cb.spec().container_tags.len());
            }
            CodebookAction::Export { out } => {
                let json = Codebook::builtin().to_json_pretty()?;
                match out {
                    Some(p) => {
                        std::fs::write(&p, json)?;
                        println!("Exported built-in codebook to {}", p.display());
                    }
                    None => println!("{json}"),
                }
            }
            CodebookAction::Generate { name, out } => {
                let mut seed = [0u8; 32];
                rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
                let cb = Codebook::from_seed(name, &seed)?;
                std::fs::write(&out, cb.to_json_pretty()?)?;
                println!(
                    "Generated custom bijective codebook '{}' (id={}) -> {}",
                    cb.name(),
                    cb.id_hex(),
                    out.display()
                );
            }
        },

        Commands::TunnelServer {
            channel,
            target,
            mode,
            encryption,
            no_encrypt,
            pacing,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let base_ns = profile.namespace.trim_matches('/');
            let c2s_ns = join_ns(base_ns, "c2s");
            let s2c_ns = join_ns(base_ns, "s2c");

            let rx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp.clone(),
                ChannelOpenOverrides {
                    namespace: Some(c2s_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov.clone(),
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let tx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(s2c_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            tunnel::run_tunnel_server(rx_ch, tx_ch, target).await?;
        }

        Commands::TunnelClient {
            channel,
            listen,
            mode,
            encryption,
            no_encrypt,
            pacing,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let base_ns = profile.namespace.trim_matches('/');
            let c2s_ns = join_ns(base_ns, "c2s");
            let s2c_ns = join_ns(base_ns, "s2c");

            let tx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp.clone(),
                ChannelOpenOverrides {
                    namespace: Some(c2s_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov.clone(),
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let rx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(s2c_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            tunnel::run_tunnel_client(tx_ch, rx_ch, listen).await?;
        }

        Commands::ProxyServer {
            channel,
            mode,
            encryption,
            no_encrypt,
            pacing,
            block_private,
            allow_hosts,
            deny_hosts,
            connect_timeout_secs,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let base_ns = profile.namespace.trim_matches('/');
            let c2s_ns = join_ns(base_ns, "proxy-c2s");
            let s2c_ns = join_ns(base_ns, "proxy-s2c");

            let rx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp.clone(),
                ChannelOpenOverrides {
                    namespace: Some(c2s_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov.clone(),
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let tx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(s2c_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let policy = proxy::ProxyServerPolicy {
                block_private,
                allow_hosts,
                deny_hosts,
                connect_timeout: std::time::Duration::from_secs(connect_timeout_secs.max(1)),
            };
            proxy::run_proxy_server(rx_ch, tx_ch, policy).await?;
        }

        Commands::ProxyClient {
            channel,
            cf_worker,
            worker_token,
            ss_ws,
            ss_password,
            listen,
            auth,
            mode,
            encryption,
            no_encrypt,
            pacing,
        } => {
            let parsed_auth = auth.as_deref().map(proxy::ProxyAuth::parse).transpose()?;
            if let Some(ss_url) = ss_ws {
                let pass = ss_password.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--ss-password <PASS> (or SHARDVEIL_SS_PASSWORD env) is required with --ss-ws"
                    )
                })?;
                proxy::run_proxy_client_ss_ws(ss_url, pass, listen, parsed_auth).await?;
                return Ok(());
            }
            if let Some(worker_url) = cf_worker {
                let token = worker_token.ok_or_else(|| {
                    anyhow::anyhow!(
                        "--worker-token <TOKEN> (or SHARDVEIL_WORKER_TOKEN env) is required with --cf-worker"
                    )
                })?;
                proxy::run_proxy_client_cf_worker(worker_url, token, listen, parsed_auth).await?;
                return Ok(());
            }

            let channel_name = channel.ok_or_else(|| {
                anyhow::anyhow!(
                    "provide a <channel> name, --cf-worker <wss://.../ws>, or --ss-ws <wss://.../ss>"
                )
            })?;
            let kp = load_identity()?;
            let profile = load_channel(&channel_name)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let base_ns = profile.namespace.trim_matches('/');
            let c2s_ns = join_ns(base_ns, "proxy-c2s");
            let s2c_ns = join_ns(base_ns, "proxy-s2c");

            let tx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp.clone(),
                ChannelOpenOverrides {
                    namespace: Some(c2s_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov.clone(),
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let rx_ch = Arc::new(open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(s2c_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?);
            proxy::run_proxy_client(tx_ch, rx_ch, listen, parsed_auth).await?;
        }

        Commands::SsExport {
            ss_ws,
            ss_password,
            tag,
            format,
        } => {
            let bundle = ss_ws::build_ss_client_bundle(&ss_ws, &ss_password, &tag)?;
            match format.trim().to_ascii_lowercase().as_str() {
                "uri" => println!("{}", bundle.ss_uri),
                "clash" => println!("{}", bundle.clash_yaml),
                "singbox" => println!("{}", bundle.singbox_json),
                "json" => println!("{}", serde_json::to_string_pretty(&bundle)?),
                "all" => {
                    println!(
                        "=== Shadowsocks SIP002/SIP003 URI (Shadowrocket / v2rayN / Stash) ==="
                    );
                    println!("{}\n", bundle.ss_uri);
                    println!("=== Clash Meta / Mihomo / Clash Verge YAML ===");
                    println!("{}\n", bundle.clash_yaml);
                    println!("=== Sing-box Outbound JSON ===");
                    println!("{}", bundle.singbox_json);
                }
                other => {
                    anyhow::bail!(
                        "unsupported --format '{other}'; expected all, uri, clash, singbox, or json"
                    );
                }
            }
        }

        Commands::SsServer {
            listen,
            path,
            ss_password,
            block_private,
            allow_hosts,
            deny_hosts,
            connect_timeout_secs,
        } => {
            let policy = proxy::ProxyServerPolicy {
                block_private,
                allow_hosts,
                deny_hosts,
                connect_timeout: std::time::Duration::from_secs(connect_timeout_secs.max(1)),
            };
            proxy::run_ss_ws_server(listen, path, ss_password, policy).await?;
        }

        Commands::Ui {
            ui_listen,
            no_browser,
            auto_connect,
        } => {
            desktop_ui::run_desktop_ui(ui_listen, !no_browser, auto_connect).await?;
        }

        Commands::Bench {
            channel,
            size,
            rounds,
            mode,
            encryption,
            no_encrypt,
            pacing,
        } => {
            let kp = load_identity()?;
            let profile = load_channel(&channel)?;
            let mode_ov = mode.as_deref().map(OperationMode::parse).transpose()?;
            let enc_ov = resolve_encryption_override(encryption.as_deref(), no_encrypt)?;
            let pacing_ov: Option<PacingConfig> = pacing
                .as_deref()
                .map(|p| PacingProfile::parse(p).map(PacingProfile::into_config))
                .transpose()?;
            let effective_label = mode
                .as_deref()
                .or(pacing.as_deref())
                .unwrap_or(profile.mode.as_str());
            let ch = open_channel_from_profile(
                &profile,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(join_ns(profile.namespace.trim_matches('/'), "bench")),
                    pacing: pacing_ov,
                    mode: mode_ov,
                    encryption: enc_ov,
                    ..ChannelOpenOverrides::default()
                },
            )?;

            let payload = vec![0x5Au8; size];
            let mut latencies = Vec::with_capacity(rounds);
            for r in 0..rounds {
                let t0 = Instant::now();
                let rec = ch.send(MessageKind::Binary, &payload, vec![]).await?;
                let ms = t0.elapsed().as_millis();
                latencies.push(ms);
                println!(
                    "round {:>2}/{}: epoch={} enc={} shards={} ({} B/shard) latency={} ms",
                    r + 1,
                    rounds,
                    rec.epoch,
                    rec.encryption.as_str(),
                    rec.total_shards_sent,
                    rec.per_shard_bytes,
                    ms
                );
            }
            latencies.sort_unstable();
            let avg = latencies.iter().sum::<u128>() as f64 / (latencies.len().max(1) as f64);
            let p50 = latencies[latencies.len() / 2];
            let p95 =
                latencies[((latencies.len() as f64 * 0.95) as usize).min(latencies.len() - 1)];
            let tele = ch.s3().rate_controller().telemetry().await;
            println!(
                "Summary (mode={effective_label}, enc={}, payload={size} B): avg={avg:.1} ms, p50={p50} ms, p95={p95} ms | AIMD rps={:.1}, bytes={} B, throttles={}",
                ch.options().encryption.as_str(),
                tele.current_rps,
                tele.total_bytes,
                tele.throttle_events
            );
        }

        Commands::Modes => {
            println!(
                "{:<16} {:<13} {:<9} {:<7} {:<12} {:<13} {:<12}",
                "MODE",
                "SHARDS(K+P+D)",
                "QUANTUM",
                "CONC",
                "MAX-OBJ(1/9)",
                "AIMD RPS",
                "BUDGET/MIN"
            );
            for m in OperationMode::ALL {
                let b = m.resolve();
                let budget = b
                    .rate
                    .max_bytes_per_minute
                    .map(|v| format!("{} MiB", v / (1024 * 1024)))
                    .unwrap_or_else(|| "unlimited".into());
                let n_shards = b.geometry.shard_count();
                let label = if m == OperationMode::Direct {
                    "direct (default)"
                } else {
                    m.as_str()
                };
                println!(
                    "{:<16} {:<13} {:<9} {:<7} {:<12} {:<13} {:<12}",
                    label,
                    format!(
                        "{}+{}+{}",
                        b.geometry.real_shards,
                        b.geometry.rs_parity_shards,
                        b.geometry.decoy_shards
                    ),
                    format!("{} B", b.geometry.min_shard_quantum),
                    b.pacing.max_concurrency,
                    format!("{}/{}", n_shards + 1, 9 * n_shards + 1),
                    format!("{:.0}..{:.0}", b.rate.min_rps, b.rate.max_rps),
                    budget
                );
            }
            println!(
                "\nTip: Override shards anytime with `--real-shards K --rs-parity P --decoy-shards D`."
            );
            println!(
                "     For private-ACL buckets, add `--no-encrypt` (`--encryption none`) to skip application-layer encryption."
            );
        }

        Commands::InstallService {
            channel,
            tunnel_target,
            proxy_server,
        } => {
            install_native_service(&channel, tunnel_target.as_deref(), proxy_server)?;
        }

        Commands::Completions { shell, out } => {
            let mut cmd = Cli::command();
            let mut buf = Vec::new();
            generate(shell, &mut cmd, "shardveil", &mut buf);
            match out {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&path, &buf)?;
                }
                None => {
                    let mut stdout = std::io::stdout().lock();
                    stdout.write_all(&buf)?;
                }
            }
        }
    }

    Ok(())
}

async fn handle_channel_cmd(action: ChannelAction) -> Result<()> {
    match action {
        ChannelAction::Add(args) => {
            let ChannelAddArgs {
                name,
                uri,
                provider,
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
                virtual_host_style,
                channel_id,
                namespace,
                peer,
                pin,
                psk,
                codebook,
                mode,
                encryption,
                no_encrypt,
                real_shards,
                rs_parity,
                decoy_shards,
                stripe_size,
                min_shard_quantum,
                magic,
                pacing,
                max_rps,
                max_mb_per_min,
                routing,
                prune_old_epochs,
                keep_old_epochs,
                create_bucket,
            } = *args;
            let _ = prune_old_epochs;
            let effective_prune = !keep_old_epochs;
            let parsed_uri = uri.as_deref().map(ChannelPairingUri::parse).transpose()?;
            let cloud_provider = CloudProvider::parse(&provider)?;
            let region = region
                .or_else(|| parsed_uri.as_ref().map(|u| u.region.clone()))
                .unwrap_or_else(|| cloud_provider.default_region().to_string());
            let endpoint = endpoint
                .or_else(|| parsed_uri.as_ref().map(|u| u.endpoint.clone()))
                .or_else(|| cloud_provider.default_endpoint(&region))
                .context(
                    "--endpoint is required (or pass --uri or a cloud --provider aws|oss|cos|b2)",
                )?;
            let bucket = bucket
                .or_else(|| parsed_uri.as_ref().map(|u| u.bucket.clone()))
                .context("--bucket is required (or pass --uri)")?;
            let force_path_style = if virtual_host_style {
                false
            } else {
                cloud_provider.default_force_path_style()
            };
            let channel_id = channel_id
                .or_else(|| parsed_uri.as_ref().map(|u| u.channel.clone()))
                .unwrap_or_else(|| name.clone());
            let peer_identity = peer
                .or_else(|| parsed_uri.as_ref().map(|u| u.peer_identity.clone()))
                .context("--peer is required (or pass --uri)")?;

            let parsed_peer = PublicIdentity::from_line(&peer_identity)?;
            let peer_pin = pin
                .or_else(|| parsed_uri.as_ref().map(|u| u.peer_pin.clone()))
                .unwrap_or_else(|| parsed_peer.fingerprint());
            parsed_peer.verify_fingerprint(&peer_pin)?;

            let psk_b64 = if let Some(raw_psk) = psk {
                if let Some(b64) = raw_psk.strip_prefix("base64:") {
                    Some(b64.to_string())
                } else {
                    Some(general_purpose::STANDARD.encode(raw_psk.as_bytes()))
                }
            } else {
                parsed_uri.and_then(|u| u.psk_b64)
            };

            let op_mode = OperationMode::parse(&mode)?;
            let enc_mode = if no_encrypt {
                EncryptionMode::None
            } else {
                EncryptionMode::parse(&encryption)?
            };
            let bundle = op_mode.resolve();
            let real_shards = real_shards.unwrap_or(bundle.geometry.real_shards);
            let rs_parity = rs_parity.unwrap_or(bundle.geometry.rs_parity_shards);
            let decoy_shards = decoy_shards.unwrap_or(bundle.geometry.decoy_shards);
            let stripe_size = stripe_size.unwrap_or(bundle.geometry.stripe_size);
            let min_shard_quantum = min_shard_quantum.unwrap_or(bundle.geometry.min_shard_quantum);
            let idex_magic = magic.as_deref().map(IdexMagic::parse_name).transpose()?;
            let pacing_profile = match pacing {
                Some(p) => PacingProfile::parse(&p)?,
                None => bundle.pacing_profile,
            };
            let routing_policy = RoutingPolicy::parse(&routing)?;

            let profile = ChannelProfile {
                name: name.clone(),
                provider: cloud_provider,
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
                force_path_style,
                channel_id,
                namespace,
                peer_identity,
                peer_pin: peer_pin.clone(),
                psk_b64,
                codebook_path: codebook,
                mode: op_mode,
                encryption: enc_mode,
                real_shards,
                rs_parity_shards: rs_parity,
                decoy_shards,
                stripe_size,
                min_shard_quantum,
                idex_magic,
                pacing: pacing_profile,
                max_rps,
                max_mb_per_min,
                routing_policy,
                extra_buckets: Vec::new(),
                prune_old_epochs: effective_prune,
            };

            // Validate full channel initialization before persisting
            let kp = load_identity()?;
            let ch = open_channel_from_profile(&profile, kp, ChannelOpenOverrides::default())?;
            if create_bucket {
                ch.router().ensure_all_buckets().await?;
            }
            save_channel(profile)?;
            println!(
                "Saved channel '{name}' (mode={}, enc={}, provider={:?}, peer pin={peer_pin}, shards={} real + {} rs + {} decoy = N-1={})",
                op_mode.as_str(),
                enc_mode.as_str(),
                cloud_provider,
                real_shards,
                rs_parity,
                decoy_shards,
                real_shards + rs_parity + decoy_shards
            );
        }

        ChannelAction::AddBucket(args) => {
            let AddBucketArgs {
                channel,
                label,
                provider,
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
                virtual_host_style,
                weight,
                no_mirror_idex,
                create_bucket,
            } = *args;
            let cloud_provider = CloudProvider::parse(&provider)?;
            let region = region.unwrap_or_else(|| cloud_provider.default_region().to_string());
            let endpoint = endpoint
                .or_else(|| cloud_provider.default_endpoint(&region))
                .context("--endpoint is required (or pass --provider aws|oss|cos|b2)")?;
            let force_path_style = if virtual_host_style {
                false
            } else {
                cloud_provider.default_force_path_style()
            };
            let mut profile = load_channel(&channel)?;
            profile.extra_buckets.retain(|b| b.label != label);
            profile.extra_buckets.push(ExtraBucketProfile {
                label: label.clone(),
                endpoint,
                bucket: bucket.clone(),
                region,
                access_key,
                secret_key,
                force_path_style,
                weight: weight.max(1),
                mirror_idex: !no_mirror_idex,
            });
            let kp = load_identity()?;
            let ch = open_channel_from_profile(&profile, kp, ChannelOpenOverrides::default())?;
            if create_bucket {
                ch.router().ensure_all_buckets().await?;
            }
            let total_buckets = 1 + profile.extra_buckets.len();
            save_channel(profile)?;
            println!(
                "Attached bucket '{label}' ({bucket}, provider={:?}) to channel '{channel}' (total buckets={total_buckets}, mirror_idex={})",
                cloud_provider, !no_mirror_idex
            );
        }

        ChannelAction::RemoveBucket { channel, label } => {
            let mut profile = load_channel(&channel)?;
            let before = profile.extra_buckets.len();
            profile.extra_buckets.retain(|b| b.label != label);
            ensure!(
                profile.extra_buckets.len() < before,
                "bucket label '{label}' not found on channel '{channel}'"
            );
            save_channel(profile)?;
            println!("Removed bucket '{label}' from channel '{channel}'");
        }

        ChannelAction::Uri { name } => {
            let kp = load_identity()?;
            let profile = load_channel(&name)?;
            let uri = ChannelPairingUri {
                endpoint: profile.endpoint,
                bucket: profile.bucket,
                region: profile.region,
                channel: profile.channel_id,
                peer_identity: kp.public_line(),
                peer_pin: kp.fingerprint(),
                psk_b64: profile.psk_b64,
            };
            println!("{}", uri.encode());
        }

        ChannelAction::List => {
            let channels = list_channels()?;
            if channels.is_empty() {
                println!("No channels configured. Run `shardveil channel add ...`");
            } else {
                for ch in channels {
                    println!(
                        "{:<14} bucket={:<16} buckets={} mode={:<9} enc={:<5} shards={}+{}+{} pacing={:?} routing={:?} pin={}",
                        ch.name,
                        ch.bucket,
                        1 + ch.extra_buckets.len(),
                        ch.mode.as_str(),
                        ch.encryption.as_str(),
                        ch.real_shards,
                        ch.rs_parity_shards,
                        ch.decoy_shards,
                        ch.pacing,
                        ch.routing_policy,
                        ch.peer_pin
                    );
                }
            }
        }
    }
    Ok(())
}

fn emit_received_envelope(
    env: &shardveil_core::transport::ReceivedEnvelope,
    out_dir: Option<&std::path::Path>,
    json: bool,
) -> Result<()> {
    match env.message.kind {
        MessageKind::File => {
            let f: FilePayloadEnvelope =
                serde_json::from_slice(&env.message.body).context("parse file payload")?;
            let raw = general_purpose::STANDARD.decode(&f.data_b64)?;
            let actual_hash = hex::encode(blake3::hash(&raw).as_bytes());
            ensure!(
                actual_hash == f.blake3,
                "received file BLAKE3 checksum mismatch"
            );
            let safe_name = std::path::Path::new(&f.filename)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("epoch-{}.bin", env.epoch));
            let saved_path = if let Some(dir) = out_dir {
                std::fs::create_dir_all(dir)?;
                let p = dir.join(&safe_name);
                std::fs::write(&p, &raw)?;
                Some(p.display().to_string())
            } else {
                None
            };
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "epoch": env.epoch,
                        "magic": env.magic.as_str(),
                        "encryption": env.encryption.as_str(),
                        "kind": "file",
                        "filename": safe_name,
                        "size": raw.len(),
                        "blake3": actual_hash,
                        "saved_path": saved_path,
                        "shards_fetched": env.shards_fetched,
                        "decoys_verified": env.decoys_verified,
                        "rs_reconstructed": env.rs_reconstructed,
                        "missing_or_corrupt": env.missing_or_corrupt,
                    })
                );
            } else {
                println!(
                    "[epoch={} magic={} shards={} decoys_verified={} rs_reconstructed={}] FILE {} ({} bytes){}",
                    env.epoch,
                    env.magic.as_str(),
                    env.shards_fetched,
                    env.decoys_verified,
                    env.rs_reconstructed,
                    safe_name,
                    raw.len(),
                    saved_path
                        .as_deref()
                        .map(|p| format!(" -> {p}"))
                        .unwrap_or_default()
                );
            }
        }
        _ => {
            let text = String::from_utf8_lossy(&env.message.body);
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "epoch": env.epoch,
                        "magic": env.magic.as_str(),
                        "encryption": env.encryption.as_str(),
                        "kind": format!("{:?}", env.message.kind),
                        "timestamp_ms": env.message.timestamp_ms,
                        "shards_fetched": env.shards_fetched,
                        "decoys_verified": env.decoys_verified,
                        "rs_reconstructed": env.rs_reconstructed,
                        "missing_or_corrupt": env.missing_or_corrupt,
                        "body": text,
                    })
                );
            } else {
                println!(
                    "[epoch={} magic={} shards={} decoys_verified={} rs_reconstructed={}] {}",
                    env.epoch,
                    env.magic.as_str(),
                    env.shards_fetched,
                    env.decoys_verified,
                    env.rs_reconstructed,
                    text
                );
            }
        }
    }
    Ok(())
}

fn resolve_encryption_override(
    encryption: Option<&str>,
    no_encrypt: bool,
) -> Result<Option<EncryptionMode>> {
    if no_encrypt {
        return Ok(Some(EncryptionMode::None));
    }
    encryption.map(EncryptionMode::parse).transpose()
}

fn join_ns(base: &str, suffix: &str) -> String {
    if base.is_empty() {
        suffix.to_string()
    } else {
        format!("{base}/{suffix}")
    }
}

fn install_native_service(
    channel: &str,
    tunnel_target: Option<&str>,
    proxy_server: bool,
) -> Result<()> {
    let exe = std::env::current_exe().context("resolve shardveil executable path")?;
    let exe_str = exe.display().to_string();

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").context("HOME not set")?;
        let plist_dir = PathBuf::from(&home).join("Library/LaunchAgents");
        std::fs::create_dir_all(&plist_dir)?;
        let label = format!("dev.shardveil.agent.{channel}");
        let plist_path = plist_dir.join(format!("{label}.plist"));

        let args_xml = if proxy_server {
            format!(
                "    <string>{exe_str}</string>\n    <string>proxy-server</string>\n    <string>{channel}</string>"
            )
        } else if let Some(target) = tunnel_target {
            format!(
                "    <string>{exe_str}</string>\n    <string>tunnel-server</string>\n    <string>{channel}</string>\n    <string>--target</string>\n    <string>{target}</string>"
            )
        } else {
            format!(
                "    <string>{exe_str}</string>\n    <string>watch</string>\n    <string>{channel}</string>"
            )
        };

        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/{label}.out.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/{label}.err.log</string>
</dict>
</plist>
"#
        );
        std::fs::write(&plist_path, plist)?;
        println!("Wrote macOS LaunchAgent plist to {}", plist_path.display());
        println!("Load with: launchctl load -w {}", plist_path.display());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let home = std::env::var("HOME").context("HOME not set")?;
        let unit_dir = PathBuf::from(&home).join(".config/systemd/user");
        std::fs::create_dir_all(&unit_dir)?;
        let unit_name = format!("shardveil-{channel}.service");
        let unit_path = unit_dir.join(&unit_name);

        let exec_start = if proxy_server {
            format!("{exe_str} proxy-server {channel}")
        } else if let Some(target) = tunnel_target {
            format!("{exe_str} tunnel-server {channel} --target {target}")
        } else {
            format!("{exe_str} watch {channel}")
        };

        let unit = format!(
            r#"[Unit]
Description=ShardVeil Agent ({channel})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"#
        );
        std::fs::write(&unit_path, unit)?;
        println!("Wrote Linux systemd user unit to {}", unit_path.display());
        println!(
            "Enable with: systemctl --user daemon-reload && systemctl --user enable --now {unit_name}"
        );
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let svc_dir = config::ensure_config_dir()?.join("services");
        std::fs::create_dir_all(&svc_dir)?;
        let xml_path = svc_dir.join(format!("shardveil-{channel}.xml"));
        let args = if proxy_server {
            format!("proxy-server {channel}")
        } else if let Some(target) = tunnel_target {
            format!("tunnel-server {channel} --target {target}")
        } else {
            format!("watch {channel}")
        };
        let xml = format!(
            r#"<service>
  <id>shardveil-{channel}</id>
  <name>ShardVeil Agent ({channel})</name>
  <description>ShardVeil E2E Covert S3 Agent for channel {channel}</description>
  <executable>{exe_str}</executable>
  <arguments>{args}</arguments>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>3</keepFiles>
  </log>
  <onfailure action="restart" delay="5 sec"/>
</service>
"#
        );
        std::fs::write(&xml_path, xml)?;
        println!(
            "Wrote Windows WinSW service config to {}",
            xml_path.display()
        );
        println!(
            "Or create a background Scheduled Task:\n  schtasks /Create /TN \"ShardVeil-{channel}\" /TR \"\\\"{exe_str}\\\" {args}\" /SC ONLOGON /RL LIMITED /F"
        );
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (exe_str, channel, tunnel_target, proxy_server);
        anyhow::bail!("automatic service installation is not supported on this OS")
    }
}

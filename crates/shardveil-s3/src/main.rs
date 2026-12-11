//! `shardveil-s3` — Zero-Knowledge S3-Compatible HTTP Relay Server CLI.

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use shardveil_s3::ServerBuilder;
use shardveil_s3::store::S3Store;
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "shardveil-s3",
    version,
    about = "Zero-knowledge S3-compatible HTTP relay server for ShardVeil (full SigV4, multipart, CAS .idex)."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<S3Subcommand>,

    /// Listen address (`127.0.0.1:9000` recommended behind nginx/Caddy TLS).
    #[arg(long, env = "SHARDVEIL_S3_LISTEN", default_value = "127.0.0.1:9000")]
    listen: SocketAddr,

    /// Persistent data directory for atomic filesystem storage (omit with --ephemeral for RAM-only zero-trace mode).
    #[arg(long, env = "SHARDVEIL_S3_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Run strictly in-memory without writing any shard bytes to disk.
    #[arg(long, default_value_t = false)]
    ephemeral: bool,

    /// AWS SigV4 Access Key ID.
    #[arg(long, env = "SHARDVEIL_S3_ACCESS_KEY", default_value = "shardveil")]
    access_key: String,

    /// AWS SigV4 Secret Access Key (required unless --dev-allow-anonymous or `completions` subcommand).
    #[arg(long, env = "SHARDVEIL_S3_SECRET_KEY")]
    secret_key: Option<String>,

    /// Additional credentials in `ACCESS_KEY:SECRET_KEY` format (repeatable).
    #[arg(long = "credential", value_name = "AK:SK")]
    extra_credentials: Vec<String>,

    /// Auto-create one or more buckets on startup (repeatable).
    #[arg(long = "bucket", env = "SHARDVEIL_S3_BUCKET")]
    buckets: Vec<String>,

    /// Optional base domain for virtual-host-style S3 routing (e.g. `s3.example.com`).
    #[arg(long, env = "SHARDVEIL_S3_VHOST_DOMAIN")]
    vhost_domain: Option<String>,

    /// Optional TTL in seconds to automatically reap expired shard objects (preserves `.idex`).
    #[arg(long, env = "SHARDVEIL_S3_TTL_SECS")]
    ttl_secs: Option<u64>,

    /// Disable SigV4 authentication (ONLY for isolated local diagnostics!).
    #[arg(long, default_value_t = false)]
    dev_allow_anonymous: bool,
}

#[derive(Debug, Subcommand)]
enum S3Subcommand {
    /// Generate shell completion scripts for `shardveil-s3` (bash, zsh, fish, powershell, elvish).
    Completions {
        /// Target shell.
        shell: Shell,
        /// Optional output file path (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Some(S3Subcommand::Completions { shell, out }) = cli.command {
        let mut cmd = Cli::command();
        let mut buf = Vec::new();
        generate(shell, &mut cmd, "shardveil-s3", &mut buf);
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
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut credentials = HashMap::new();
    if let Some(sk) = cli.secret_key {
        credentials.insert(cli.access_key.clone(), sk);
    } else if !cli.dev_allow_anonymous {
        anyhow::bail!(
            "--secret-key (or SHARDVEIL_S3_SECRET_KEY) is required unless --dev-allow-anonymous is set"
        );
    }
    for pair in &cli.extra_credentials {
        let (ak, sk) = pair
            .split_once(':')
            .context("--credential must be formatted as ACCESS_KEY:SECRET_KEY")?;
        credentials.insert(ak.to_string(), sk.to_string());
    }

    let store = if cli.ephemeral {
        info!("Starting shardveil-s3 in EPHEMERAL RAM-only zero-trace mode");
        Arc::new(S3Store::in_memory())
    } else {
        let dir = cli
            .data_dir
            .unwrap_or_else(|| PathBuf::from("./shardveil-s3-data"));
        info!(path = %dir.display(), "Starting shardveil-s3 with atomic filesystem store");
        Arc::new(S3Store::on_disk(&dir).context("initialize filesystem S3 store")?)
    };

    for bucket in &cli.buckets {
        store.ensure_bucket(bucket).await.map_err(|e| {
            anyhow::anyhow!("failed to auto-create bucket '{bucket}': {}", e.message)
        })?;
        info!(bucket = %bucket, "Bucket ready");
    }

    if cli.dev_allow_anonymous {
        warn!("Running with --dev-allow-anonymous: SigV4 verification is DISABLED!");
    }

    if let Some(ttl_secs) = cli.ttl_secs {
        let ttl = Duration::from_secs(ttl_secs.max(10));
        let reaper_store = Arc::clone(&store);
        tokio::spawn(async move {
            let interval_secs = (ttl_secs / 4).clamp(5, 300);
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            loop {
                ticker.tick().await;
                let removed = reaper_store.sweep_expired(ttl).await;
                if removed > 0 {
                    info!(removed, ttl_secs, "Reaped expired dead-drop shards");
                }
            }
        });
    }

    let router = ServerBuilder {
        store,
        credentials,
        virtual_host_domain: cli.vhost_domain,
        allow_anonymous: cli.dev_allow_anonymous,
    }
    .build_router();

    let listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("bind S3 HTTP listener on {}", cli.listen))?;
    info!(listen = %cli.listen, "shardveil-s3 zero-knowledge S3 relay listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("shardveil-s3 server exited unexpectedly")?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("install Unix SIGTERM signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    info!("Received shutdown signal, stopping shardveil-s3 gracefully...");
}

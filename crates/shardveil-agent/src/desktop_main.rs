//! `shardveil-desktop` — Lightweight Cross-Platform Desktop Proxy Client (Windows / macOS / Linux).

use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;

#[derive(Debug, Parser)]
#[command(
    name = "shardveil-desktop",
    version,
    about = "ShardVeil cross-platform desktop proxy control panel (Entry 1C SS-over-WS, 1B Direct WS, 1A R2 S3)."
)]
struct DesktopCli {
    /// Local address for the embedded desktop control UI.
    #[arg(long, default_value = "127.0.0.1:10888")]
    ui_listen: SocketAddr,
    /// Do not automatically open the default browser on launch.
    #[arg(long, default_value_t = false)]
    no_browser: bool,
    /// Automatically start the saved proxy profile on launch.
    #[arg(long, default_value_t = false)]
    auto_connect: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = DesktopCli::parse();
    shardveil_agent::desktop_ui::run_desktop_ui(cli.ui_listen, !cli.no_browser, cli.auto_connect)
        .await
}

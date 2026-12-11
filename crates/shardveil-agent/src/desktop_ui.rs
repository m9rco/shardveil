//! Lightweight Cross-Platform Desktop Control Panel (`shardveil-desktop` / `shardveil ui`).
//!
//! Pure Rust embedded HTTP SPA (`axum`) + background proxy task supervisor + native OS
//! system proxy toggle (macOS / Windows / Linux) + offline SVG QR generator for `ss://` URIs.
//! Compiles with zero C/GUI/X11/WebView2 runtime dependencies on every CI target.

use crate::config::{ChannelOpenOverrides, load_channel, load_identity, open_channel_from_profile};
use crate::proxy::{
    ProxyAuth, run_proxy_client, run_proxy_client_cf_worker, run_proxy_client_ss_ws,
};
use crate::ss_ws::build_ss_client_bundle;
use crate::sysproxy::{disable_system_proxy, enable_system_proxy, open_browser_url, platform_name};
use anyhow::{Context, Result, anyhow};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};
use shardveil_core::idex::IdexMagic;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use url::Url;

const INDEX_HTML: &str = include_str!("ui_assets/index.html");
const MAX_LOGS: usize = 80;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopProfile {
    #[serde(default = "default_mode")]
    pub mode: String, // "ss_ws" | "cf_worker" | "s3_channel"
    #[serde(default)]
    pub ss_ws_url: String,
    #[serde(default)]
    pub ss_password: String,
    #[serde(default)]
    pub cf_worker_url: String,
    #[serde(default)]
    pub worker_token: String,
    #[serde(default = "default_channel")]
    pub channel_name: String,
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    #[serde(default)]
    pub local_auth: String,
    #[serde(default = "default_tag")]
    pub ss_tag: String,
}

fn default_mode() -> String {
    "ss_ws".to_string()
}
fn default_channel() -> String {
    "cf-exit".to_string()
}
fn default_listen() -> String {
    "127.0.0.1:10808".to_string()
}
fn default_tag() -> String {
    "ShardVeil-CF".to_string()
}

impl Default for DesktopProfile {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            ss_ws_url: String::new(),
            ss_password: String::new(),
            cf_worker_url: String::new(),
            worker_token: String::new(),
            channel_name: default_channel(),
            listen_addr: default_listen(),
            local_auth: String::new(),
            ss_tag: default_tag(),
        }
    }
}

struct ActiveRunner {
    mode: String,
    listen: SocketAddr,
    handle: JoinHandle<()>,
}

struct DesktopState {
    profile: DesktopProfile,
    active: Option<ActiveRunner>,
    system_proxy_enabled: bool,
    logs: VecDeque<String>,
}

impl DesktopState {
    fn push_log(&mut self, msg: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.logs.push_back(format!("[{ts}] {}", msg.into()));
        while self.logs.len() > MAX_LOGS {
            self.logs.pop_front();
        }
    }

    fn snapshot(&self) -> StatusPayload {
        StatusPayload {
            platform: platform_name(),
            running: self.active.is_some(),
            active_mode: self.active.as_ref().map(|a| a.mode.clone()),
            active_listen: self.active.as_ref().map(|a| a.listen.to_string()),
            system_proxy_enabled: self.system_proxy_enabled,
            profile: self.profile.clone(),
            logs: self.logs.iter().cloned().collect(),
        }
    }
}

type SharedState = Arc<Mutex<DesktopState>>;

#[derive(Debug, Serialize)]
struct StatusPayload {
    platform: &'static str,
    running: bool,
    active_mode: Option<String>,
    active_listen: Option<String>,
    system_proxy_enabled: bool,
    profile: DesktopProfile,
    logs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SysProxyReq {
    enable: bool,
}

#[derive(Debug, Deserialize)]
struct SsExportReq {
    ss_ws_url: String,
    ss_password: String,
    tag: Option<String>,
}

#[derive(Debug, Serialize)]
struct SsExportResp {
    ss_uri: String,
    clash_yaml: String,
    singbox_json: String,
    qr_svg: String,
}

#[derive(Debug, Serialize)]
struct ProbeResp {
    health_ms: Option<u128>,
    proxy_ms: Option<u128>,
    exit_ip: Option<String>,
    note: Option<String>,
}

fn desktop_profile_path() -> PathBuf {
    let base = std::env::var("SHARDVEIL_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| ".".into());
            PathBuf::from(home).join(".shardveil")
        });
    base.join("desktop.json")
}

fn load_desktop_profile() -> DesktopProfile {
    let path = desktop_profile_path();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<DesktopProfile>(&s).ok())
        .unwrap_or_default()
}

fn save_desktop_profile(p: &DesktopProfile) -> Result<()> {
    let path = desktop_profile_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_string_pretty(p)?;
    std::fs::write(&path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn api_error(status: StatusCode, msg: impl ToString) -> axum::response::Response {
    (
        status,
        Json(serde_json::json!({ "error": msg.to_string() })),
    )
        .into_response()
}

async fn handle_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn handle_status(State(st): State<SharedState>) -> Json<StatusPayload> {
    Json(st.lock().await.snapshot())
}

async fn handle_save_profile(
    State(st): State<SharedState>,
    Json(profile): Json<DesktopProfile>,
) -> axum::response::Response {
    if let Err(e) = save_desktop_profile(&profile) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let mut guard = st.lock().await;
    guard.profile = profile;
    guard.push_log("Saved desktop profile");
    Json(guard.snapshot()).into_response()
}

async fn start_proxy_inner(st: &SharedState, profile: DesktopProfile) -> Result<StatusPayload> {
    let listen: SocketAddr = profile
        .listen_addr
        .trim()
        .parse()
        .with_context(|| format!("invalid listen address '{}'", profile.listen_addr))?;
    let auth = if profile.local_auth.trim().is_empty() {
        None
    } else {
        Some(ProxyAuth::parse(profile.local_auth.trim())?)
    };

    // Stop any previous proxy first
    {
        let mut guard = st.lock().await;
        if let Some(prev) = guard.active.take() {
            prev.handle.abort();
            guard.push_log(format!("Stopped previous {} proxy", prev.mode));
        }
    }

    let mode = profile.mode.trim().to_ascii_lowercase();
    let st_err = Arc::clone(st);

    let handle: JoinHandle<()> = match mode.as_str() {
        "ss_ws" => {
            let url = profile.ss_ws_url.trim().to_string();
            let pass = profile.ss_password.trim().to_string();
            if url.is_empty() || pass.is_empty() {
                return Err(anyhow!(
                    "Entry 1C requires both SS-over-WS URL and password"
                ));
            }
            tokio::spawn(async move {
                if let Err(e) = run_proxy_client_ss_ws(url, pass, listen, auth).await {
                    warn!(error = %e, "desktop SS-WS proxy exited with error");
                    let mut g = st_err.lock().await;
                    g.push_log(format!("SS-WS proxy error: {e}"));
                    g.active = None;
                }
            })
        }
        "cf_worker" => {
            let url = profile.cf_worker_url.trim().to_string();
            let tok = profile.worker_token.trim().to_string();
            if url.is_empty() || tok.is_empty() {
                return Err(anyhow!(
                    "Entry 1B requires both Worker WS URL and Bearer token"
                ));
            }
            tokio::spawn(async move {
                if let Err(e) = run_proxy_client_cf_worker(url, tok, listen, auth).await {
                    warn!(error = %e, "desktop CF Worker proxy exited with error");
                    let mut g = st_err.lock().await;
                    g.push_log(format!("CF Worker proxy error: {e}"));
                    g.active = None;
                }
            })
        }
        "s3_channel" => {
            let ch_name = profile.channel_name.trim().to_string();
            if ch_name.is_empty() {
                return Err(anyhow!("Entry 1A requires a configured S3 channel name"));
            }
            let kp = load_identity()?;
            let ch_prof = load_channel(&ch_name)?;
            let base_ns = ch_prof.namespace.trim_matches('/');
            let c2s_ns = if base_ns.is_empty() {
                "proxy-c2s".to_string()
            } else {
                format!("{base_ns}/proxy-c2s")
            };
            let s2c_ns = if base_ns.is_empty() {
                "proxy-s2c".to_string()
            } else {
                format!("{base_ns}/proxy-s2c")
            };
            let tx_ch = Arc::new(open_channel_from_profile(
                &ch_prof,
                kp.clone(),
                ChannelOpenOverrides {
                    namespace: Some(c2s_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    ..ChannelOpenOverrides::default()
                },
            )?);
            let rx_ch = Arc::new(open_channel_from_profile(
                &ch_prof,
                kp,
                ChannelOpenOverrides {
                    namespace: Some(s2c_ns),
                    magic: Some(IdexMagic::Sv5mp),
                    ..ChannelOpenOverrides::default()
                },
            )?);
            tokio::spawn(async move {
                if let Err(e) = run_proxy_client(tx_ch, rx_ch, listen, auth).await {
                    warn!(error = %e, "desktop S3 proxy exited with error");
                    let mut g = st_err.lock().await;
                    g.push_log(format!("S3 proxy error: {e}"));
                    g.active = None;
                }
            })
        }
        other => return Err(anyhow!("unsupported mode '{other}'")),
    };

    let _ = save_desktop_profile(&profile);
    let mut guard = st.lock().await;
    guard.profile = profile;
    guard.active = Some(ActiveRunner {
        mode: mode.clone(),
        listen,
        handle,
    });
    guard.push_log(format!("Started {mode} proxy on {listen}"));
    Ok(guard.snapshot())
}

async fn handle_connect(
    State(st): State<SharedState>,
    Json(profile): Json<DesktopProfile>,
) -> axum::response::Response {
    match start_proxy_inner(&st, profile).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e),
    }
}

async fn handle_disconnect(State(st): State<SharedState>) -> Json<StatusPayload> {
    let mut guard = st.lock().await;
    if let Some(prev) = guard.active.take() {
        prev.handle.abort();
        guard.push_log(format!("Stopped {} proxy on {}", prev.mode, prev.listen));
    }
    if guard.system_proxy_enabled
        && let Ok(res) = disable_system_proxy()
    {
        guard.system_proxy_enabled = false;
        guard.push_log(res.detail);
    }
    Json(guard.snapshot())
}

async fn handle_sysproxy(
    State(st): State<SharedState>,
    Json(req): Json<SysProxyReq>,
) -> axum::response::Response {
    let mut guard = st.lock().await;
    if req.enable {
        let listen = match guard.active.as_ref() {
            Some(a) => a.listen,
            None => match guard.profile.listen_addr.parse::<SocketAddr>() {
                Ok(addr) => addr,
                Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
            },
        };
        match enable_system_proxy(listen) {
            Ok(res) => {
                guard.system_proxy_enabled = res.enabled;
                guard.push_log(res.detail);
                Json(guard.snapshot()).into_response()
            }
            Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    } else {
        match disable_system_proxy() {
            Ok(res) => {
                guard.system_proxy_enabled = false;
                guard.push_log(res.detail);
                Json(guard.snapshot()).into_response()
            }
            Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    }
}

pub fn render_qr_svg(content: &str) -> Result<String> {
    let code = QrCode::new(content.as_bytes()).context("generate QR code")?;
    let xml = code
        .render::<svg::Color>()
        .min_dimensions(176, 176)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Ok(xml)
}

async fn handle_ss_export(Json(req): Json<SsExportReq>) -> axum::response::Response {
    let tag = req
        .tag
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("ShardVeil-CF");
    let bundle = match build_ss_client_bundle(&req.ss_ws_url, &req.ss_password, tag) {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e),
    };
    let qr_svg = match render_qr_svg(&bundle.ss_uri) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    Json(SsExportResp {
        ss_uri: bundle.ss_uri,
        clash_yaml: bundle.clash_yaml,
        singbox_json: bundle.singbox_json,
        qr_svg,
    })
    .into_response()
}

async fn handle_probe(
    State(st): State<SharedState>,
    Json(profile): Json<DesktopProfile>,
) -> axum::response::Response {
    // 1. Direct Worker edge healthz probe (if ws/http URL available)
    let raw_url = match profile.mode.as_str() {
        "ss_ws" => profile.ss_ws_url.as_str(),
        "cf_worker" => profile.cf_worker_url.as_str(),
        _ => "",
    };
    let mut health_ms = None;
    let mut note = None;

    if !raw_url.trim().is_empty()
        && let Ok(mut parsed) = Url::parse(raw_url.trim())
    {
        let target_scheme = match parsed.scheme() {
            "wss" | "https" => "https",
            _ => "http",
        };
        let _ = parsed.set_scheme(target_scheme);
        parsed.set_path("/_shardveil/healthz");
        parsed.set_query(None);
        if let Ok(client) = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
        {
            let t0 = Instant::now();
            match client.get(parsed.as_str()).send().await {
                Ok(resp) if resp.status().is_success() => {
                    health_ms = Some(t0.elapsed().as_millis());
                }
                Ok(resp) => {
                    note = Some(format!("healthz HTTP {}", resp.status().as_u16()));
                }
                Err(e) => {
                    note = Some(format!("healthz error: {e}"));
                }
            }
        }
    }

    // 2. If proxy is running locally, also probe real exit IP through the active local proxy
    let active_listen = st.lock().await.active.as_ref().map(|a| a.listen);
    let mut proxy_ms = None;
    let mut exit_ip = None;
    if let Some(listen) = active_listen {
        let proxy_url = if profile.local_auth.trim().is_empty() {
            format!("http://{listen}")
        } else {
            format!("http://{}@{listen}", profile.local_auth.trim())
        };
        if let Ok(proxy) = reqwest::Proxy::all(&proxy_url)
            && let Ok(client) = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_secs(15))
                .build()
        {
            let t0 = Instant::now();
            match client.get("https://httpbin.org/ip").send().await {
                Ok(resp) if resp.status().is_success() => {
                    proxy_ms = Some(t0.elapsed().as_millis());
                    if let Ok(bytes) = resp.bytes().await
                        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    {
                        exit_ip = v
                            .get("origin")
                            .and_then(|x| x.as_str())
                            .map(ToString::to_string);
                    }
                }
                Ok(resp) => {
                    note = Some(format!("proxy probe HTTP {}", resp.status().as_u16()));
                }
                Err(e) => {
                    note = Some(format!("proxy probe failed: {e}"));
                }
            }
        }
    } else if note.is_none() {
        note = Some("Start proxy first to measure live exit IP".to_string());
    }

    {
        let mut g = st.lock().await;
        g.push_log(format!(
            "Probe result: health={health_ms:?}ms proxy={proxy_ms:?}ms exit_ip={exit_ip:?}"
        ));
    }

    Json(ProbeResp {
        health_ms,
        proxy_ms,
        exit_ip,
        note,
    })
    .into_response()
}

/// Launch the lightweight cross-platform ShardVeil Desktop control panel (`http://127.0.0.1:10888`).
pub async fn run_desktop_ui(
    ui_listen: SocketAddr,
    open_browser: bool,
    auto_connect: bool,
) -> Result<()> {
    let profile = load_desktop_profile();
    let mut initial = DesktopState {
        profile: profile.clone(),
        active: None,
        system_proxy_enabled: false,
        logs: VecDeque::new(),
    };
    initial.push_log(format!(
        "ShardVeil Desktop initialized on {}",
        platform_name()
    ));
    let state: SharedState = Arc::new(Mutex::new(initial));

    if auto_connect && let Err(e) = start_proxy_inner(&state, profile).await {
        warn!(error = %e, "auto-connect skipped");
        state
            .lock()
            .await
            .push_log(format!("Auto-connect skipped: {e}"));
    }

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/api/status", get(handle_status))
        .route("/api/profile", post(handle_save_profile))
        .route("/api/connect", post(handle_connect))
        .route("/api/disconnect", post(handle_disconnect))
        .route("/api/sysproxy", post(handle_sysproxy))
        .route("/api/probe", post(handle_probe))
        .route("/api/ss-export", post(handle_ss_export))
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind(ui_listen)
        .await
        .with_context(|| format!("bind desktop UI on {ui_listen}"))?;
    let bound = listener.local_addr().unwrap_or(ui_listen);
    let url = format!("http://{bound}");

    info!(url = %url, "ShardVeil Desktop UI listening");
    println!("ShardVeil Desktop Control Panel running at {url}");
    println!("  Press Ctrl+C to stop (automatically restores OS system proxy if enabled).");

    if open_browser {
        open_browser_url(&url);
    }

    let shutdown_state = Arc::clone(&state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            let mut g = shutdown_state.lock().await;
            if let Some(a) = g.active.take() {
                a.handle.abort();
            }
            if g.system_proxy_enabled {
                let _ = disable_system_proxy();
                g.system_proxy_enabled = false;
            }
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_svg_renders_valid_svg_for_ss_uri() {
        let bundle =
            build_ss_client_bundle("wss://sv.example.com/ss", "pass1234", "ShardVeil").unwrap();
        let svg = render_qr_svg(&bundle.ss_uri).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }
}

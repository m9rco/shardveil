//! Covert End-to-End Encrypted Traffic Proxy over Multi-Cloud S3 (Mixed SOCKS5 + HTTP/HTTPS).
//!
//! Unlike the static point-to-point `tunnel-client`/`tunnel-server` (for fixed targets like SSH),
//! `proxy-client` + `proxy-server` turns any ShardVeil S3 channel into a full dynamic multi-target
//! traffic proxy supporting:
//! - **Unified Mixed Port**: Auto-detects SOCKS5 (`0x05`, RFC 1928/1929) AND HTTP/HTTPS Proxy
//!   (`CONNECT` + plain HTTP forwarding) on a single local listen port (default `127.0.0.1:10808`).
//! - **Zero Local DNS Leaks**: Domain targets (`socks5h://`, HTTP `CONNECT`, HTTP URL) are forwarded
//!   verbatim through the encrypted S3 tunnel and resolved exclusively on the remote `proxy-server`.
//! - **Multiplexed Frame Coalescing**: Concurrent browser/CLI streams coalesce into shared `N - 1`
//!   S3 shard commits, dramatically lowering S3 request volume and cloud egress costs.
//! - **Optional Access & SSRF Guardrails**: Constant-time `--auth user:pass` on `proxy-client`, plus
//!   `--block-private`, `--allow-host`, and `--deny-host` policies on `proxy-server`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose};
use futures_util::{SinkExt, StreamExt};
use shardveil_core::transport::ShardVeilChannel;
use shardveil_core::u5sv1::MessageKind;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tracing::{debug, info, warn};
use url::Url;

const WS_OPEN_VERSION: u8 = 0x01;

const OP_DATA: u8 = 0x02;
const OP_CLOSE: u8 = 0x03;
const OP_PROXY_OPEN: u8 = 0x10;
const OP_PROXY_OPEN_ACK: u8 = 0x11;

const STATUS_OK: u8 = 0x00;
const STATUS_GENERAL_FAILURE: u8 = 0x01;
const STATUS_NOT_ALLOWED: u8 = 0x02;
const STATUS_HOST_UNREACHABLE: u8 = 0x03;
const STATUS_CONN_REFUSED: u8 = 0x04;

const COALESCE_WINDOW: Duration = Duration::from_millis(20);
const MAX_BATCH_BYTES: usize = 192 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const OPEN_ACK_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl ProxyAuth {
    pub fn parse(spec: &str) -> Result<Self> {
        let Some((user, pass)) = spec.split_once(':') else {
            bail!("--auth must be formatted as '<username>:<password>'");
        };
        ensure!(!user.is_empty(), "--auth username cannot be empty");
        ensure!(
            user.len() <= 255 && pass.len() <= 255,
            "--auth fields must be <= 255 bytes"
        );
        Ok(Self {
            username: user.to_string(),
            password: pass.to_string(),
        })
    }

    pub fn verify(&self, user: &str, pass: &str) -> bool {
        let u_ok = bool::from(self.username.as_bytes().ct_eq(user.as_bytes()));
        let p_ok = bool::from(self.password.as_bytes().ct_eq(pass.as_bytes()));
        u_ok && p_ok
    }

    pub fn verify_basic_header(&self, header_val: &str) -> bool {
        let trimmed = header_val.trim();
        let Some(b64) = trimmed
            .strip_prefix("Basic ")
            .or_else(|| trimmed.strip_prefix("basic "))
        else {
            return false;
        };
        let Ok(decoded) = general_purpose::STANDARD.decode(b64.trim()) else {
            return false;
        };
        let Ok(cred) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((u, p)) = cred.split_once(':') else {
            return false;
        };
        self.verify(u, p)
    }
}

#[derive(Debug, Clone)]
pub struct ProxyServerPolicy {
    /// When `true`, blocks connections to loopback, RFC1918, link-local, ULA, and multicast IPs.
    pub block_private: bool,
    /// Optional domain/host allowlist (exact match or `*.suffix`). Empty = allow all.
    pub allow_hosts: Vec<String>,
    /// Optional domain/host denylist (exact match or `*.suffix`).
    pub deny_hosts: Vec<String>,
    /// TCP dial timeout for each proxied destination.
    pub connect_timeout: Duration,
}

impl Default for ProxyServerPolicy {
    fn default() -> Self {
        Self {
            block_private: false,
            allow_hosts: Vec::new(),
            deny_hosts: Vec::new(),
            connect_timeout: Duration::from_secs(15),
        }
    }
}

impl ProxyServerPolicy {
    pub fn check_host_name(&self, host: &str) -> Result<(), String> {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err("empty destination host".into());
        }
        if self
            .deny_hosts
            .iter()
            .any(|pat| host_matches_pattern(&normalized, pat))
        {
            return Err(format!(
                "destination '{host}' blocked by --deny-host policy"
            ));
        }
        if !self.allow_hosts.is_empty()
            && !self
                .allow_hosts
                .iter()
                .any(|pat| host_matches_pattern(&normalized, pat))
        {
            return Err(format!(
                "destination '{host}' not permitted by --allow-host policy"
            ));
        }
        Ok(())
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        if self.block_private && is_non_public_ip(ip) {
            return Err(format!(
                "destination IP {ip} blocked by --block-private policy"
            ));
        }
        Ok(())
    }
}

fn host_matches_pattern(host_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        host_lower == suffix || host_lower.ends_with(&format!(".{suffix}"))
    } else {
        host_lower == pat
    }
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved 240.0.0.0/4
        || o[0] >= 240
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_v4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
}

#[derive(Debug, Clone)]
struct ProxyFrame {
    op: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

fn encode_batch(frames: &[ProxyFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(frames.len() as u32).to_be_bytes());
    for f in frames {
        out.push(f.op);
        out.extend_from_slice(&f.stream_id.to_be_bytes());
        out.extend_from_slice(&(f.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&f.payload);
    }
    out
}

fn decode_batch(raw: &[u8]) -> Result<Vec<ProxyFrame>> {
    ensure!(raw.len() >= 4, "proxy batch too short");
    let count = u32::from_be_bytes(raw[0..4].try_into()?) as usize;
    let mut pos = 4usize;
    let mut frames = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        ensure!(pos + 9 <= raw.len(), "truncated proxy frame header");
        let op = raw[pos];
        let stream_id = u32::from_be_bytes(raw[pos + 1..pos + 5].try_into()?);
        let len = u32::from_be_bytes(raw[pos + 5..pos + 9].try_into()?) as usize;
        pos += 9;
        ensure!(pos + len <= raw.len(), "truncated proxy frame payload");
        let payload = raw[pos..pos + len].to_vec();
        pos += len;
        frames.push(ProxyFrame {
            op,
            stream_id,
            payload,
        });
    }
    Ok(frames)
}

fn encode_open_target(host: &str, port: u16) -> Result<Vec<u8>> {
    let hb = host.as_bytes();
    ensure!(
        !hb.is_empty() && hb.len() <= 1024,
        "invalid proxy target host length"
    );
    let mut out = Vec::with_capacity(2 + hb.len() + 2);
    out.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn decode_open_target(payload: &[u8]) -> Result<(String, u16)> {
    ensure!(payload.len() >= 4, "proxy open payload too short");
    let hlen = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    ensure!(
        payload.len() == 2 + hlen + 2,
        "proxy open payload length mismatch"
    );
    let host = std::str::from_utf8(&payload[2..2 + hlen])
        .context("proxy target host is not valid UTF-8")?
        .to_string();
    let port = u16::from_be_bytes([payload[2 + hlen], payload[3 + hlen]]);
    Ok((host, port))
}

fn encode_open_ack(status: u8, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + message.len());
    out.push(status);
    out.extend_from_slice(message.as_bytes());
    out
}

fn decode_open_ack(payload: &[u8]) -> (u8, String) {
    if payload.is_empty() {
        return (STATUS_GENERAL_FAILURE, "empty ack".into());
    }
    let status = payload[0];
    let msg = String::from_utf8_lossy(&payload[1..]).into_owned();
    (status, msg)
}

type StreamMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
type AckMap = Arc<Mutex<HashMap<u32, oneshot::Sender<(u8, String)>>>>;

/// Run the local mixed SOCKS5 + HTTP/HTTPS proxy listener (`proxy-client`).
/// Sends outbound multiplexed frames on `tx_ch` (`<ns>/proxy-c2s`) and receives on `rx_ch` (`<ns>/proxy-s2c`).
pub async fn run_proxy_client(
    tx_ch: Arc<ShardVeilChannel>,
    rx_ch: Arc<ShardVeilChannel>,
    listen_addr: SocketAddr,
    auth: Option<ProxyAuth>,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind proxy-client on {listen_addr}"))?;
    let bound = listener.local_addr().unwrap_or(listen_addr);

    info!(
        listen = %bound,
        auth_enabled = auth.is_some(),
        "ShardVeil E2E covert traffic proxy (Mixed SOCKS5 + HTTP/HTTPS) listening"
    );
    println!("ShardVeil Covert Traffic Proxy (Mixed SOCKS5 + HTTP/HTTPS) listening on {bound}");
    println!("  SOCKS5 (remote DNS): export ALL_PROXY=socks5h://{bound}");
    println!("  HTTP / HTTPS Proxy : export HTTPS_PROXY=http://{bound} HTTP_PROXY=http://{bound}");

    let (out_tx, out_rx) = mpsc::channel::<ProxyFrame>(512);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_acks: AckMap = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));
    let auth_arc = auth.map(Arc::new);

    let tx_task = tokio::spawn(run_s3_tx_loop(tx_ch, out_rx));
    let rx_task = tokio::spawn(run_client_rx_loop(
        rx_ch,
        Arc::clone(&streams),
        Arc::clone(&pending_acks),
    ));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (socket, peer_addr) = accept_res?;
                let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
                let out_tx_c = out_tx.clone();
                let streams_c = Arc::clone(&streams);
                let acks_c = Arc::clone(&pending_acks);
                let auth_c = auth_arc.clone();

                tokio::spawn(async move {
                    if let Err(e) = handle_local_proxy_connection(
                        stream_id,
                        socket,
                        peer_addr,
                        out_tx_c,
                        streams_c,
                        acks_c,
                        auth_c,
                    )
                    .await
                    {
                        debug!(stream_id, peer = %peer_addr, error = %e, "local proxy stream closed");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Stopping proxy-client...");
                break;
            }
        }
    }

    tx_task.abort();
    rx_task.abort();
    Ok(())
}

/// Normalize a user-supplied Cloudflare Worker endpoint (`https://...`, `http://...`, `wss://...`,
/// or `ws://...`) into a ready-to-dial WebSocket URL, defaulting empty/root paths to `/ws`.
pub fn normalize_cf_worker_ws_url(raw: &str) -> Result<String> {
    let mut parsed =
        Url::parse(raw.trim()).with_context(|| format!("invalid --cf-worker URL '{raw}'"))?;
    match parsed.scheme() {
        "wss" | "ws" => {}
        "https" => {
            parsed
                .set_scheme("wss")
                .map_err(|_| anyhow!("failed to convert https:// to wss://"))?;
        }
        "http" => {
            parsed
                .set_scheme("ws")
                .map_err(|_| anyhow!("failed to convert http:// to ws://"))?;
        }
        other => {
            bail!(
                "unsupported --cf-worker URL scheme '{other}'; use wss://, ws://, https://, or http://"
            );
        }
    }
    if parsed.path().is_empty() || parsed.path() == "/" {
        parsed.set_path("/ws");
    }
    Ok(parsed.to_string())
}

/// Encode an Entry 1B binary WebSocket Open Frame:
/// `[0x01, host_len_u16_be, host_utf8, port_u16_be, optional_early_data...]`.
fn encode_ws_open_frame(host: &str, port: u16, early_data: &[u8]) -> Result<Vec<u8>> {
    let hb = host.as_bytes();
    ensure!(
        !hb.is_empty() && hb.len() <= u16::MAX as usize,
        "invalid target host length"
    );
    let mut out = Vec::with_capacity(1 + 2 + hb.len() + 2 + early_data.len());
    out.push(WS_OPEN_VERSION);
    out.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(early_data);
    Ok(out)
}

/// Run the local mixed SOCKS5 + HTTP/HTTPS proxy listener over a Cloudflare Workers Entry 1B
/// direct stateless WebSocket exit (`wss://<worker>/ws`, Bearer token auth).
pub async fn run_proxy_client_cf_worker(
    worker_url: String,
    worker_token: String,
    listen_addr: SocketAddr,
    auth: Option<ProxyAuth>,
) -> Result<()> {
    let ws_url = normalize_cf_worker_ws_url(&worker_url)?;
    let token = worker_token.trim().to_string();
    ensure!(
        !token.is_empty(),
        "--worker-token (or SHARDVEIL_WORKER_TOKEN) is required with --cf-worker"
    );

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind proxy-client on {listen_addr}"))?;
    let bound = listener.local_addr().unwrap_or(listen_addr);

    info!(
        listen = %bound,
        worker = %ws_url,
        auth_enabled = auth.is_some(),
        "ShardVeil Cloudflare Worker Entry 1B proxy (Mixed SOCKS5 + HTTP/HTTPS) listening"
    );
    println!("ShardVeil Cloudflare Worker Direct WS Proxy (Entry 1B) listening on {bound}");
    println!("  Worker Exit        : {ws_url}");
    println!("  SOCKS5 (remote DNS): export ALL_PROXY=socks5h://{bound}");
    println!("  HTTP / HTTPS Proxy : export HTTPS_PROXY=http://{bound} HTTP_PROXY=http://{bound}");

    let (out_tx, out_rx) = mpsc::channel::<ProxyFrame>(512);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_acks: AckMap = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));
    let auth_arc = auth.map(Arc::new);

    let dispatcher_task = tokio::spawn(run_cf_worker_dispatcher(
        Arc::new(ws_url),
        Arc::new(token),
        out_rx,
        Arc::clone(&streams),
        Arc::clone(&pending_acks),
    ));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (socket, peer_addr) = accept_res?;
                let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
                let out_tx_c = out_tx.clone();
                let streams_c = Arc::clone(&streams);
                let acks_c = Arc::clone(&pending_acks);
                let auth_c = auth_arc.clone();

                tokio::spawn(async move {
                    if let Err(e) = handle_local_proxy_connection(
                        stream_id,
                        socket,
                        peer_addr,
                        out_tx_c,
                        streams_c,
                        acks_c,
                        auth_c,
                    )
                    .await
                    {
                        debug!(stream_id, peer = %peer_addr, error = %e, "local CF Worker proxy stream closed");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Stopping CF Worker proxy-client...");
                break;
            }
        }
    }

    dispatcher_task.abort();
    Ok(())
}

async fn run_cf_worker_dispatcher(
    ws_url: Arc<String>,
    worker_token: Arc<String>,
    mut out_rx: mpsc::Receiver<ProxyFrame>,
    streams: StreamMap,
    pending_acks: AckMap,
) {
    let mut ws_writers: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();

    while let Some(frame) = out_rx.recv().await {
        match frame.op {
            OP_PROXY_OPEN => {
                let (host, port) = match decode_open_target(&frame.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(ack_tx) = pending_acks.lock().await.remove(&frame.stream_id) {
                            let _ = ack_tx.send((STATUS_GENERAL_FAILURE, e.to_string()));
                        }
                        continue;
                    }
                };
                let (ws_tx, ws_rx) = mpsc::channel::<Vec<u8>>(256);
                ws_writers.insert(frame.stream_id, ws_tx);

                let url_c = Arc::clone(&ws_url);
                let tok_c = Arc::clone(&worker_token);
                let streams_c = Arc::clone(&streams);
                let acks_c = Arc::clone(&pending_acks);
                let sid = frame.stream_id;

                tokio::spawn(async move {
                    run_cf_worker_stream(sid, url_c, tok_c, host, port, ws_rx, streams_c, acks_c)
                        .await;
                });
            }
            OP_DATA => {
                if let Some(tx) = ws_writers.get(&frame.stream_id).cloned()
                    && tx.send(frame.payload).await.is_err()
                {
                    ws_writers.remove(&frame.stream_id);
                }
            }
            OP_CLOSE => {
                ws_writers.remove(&frame.stream_id);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cf_worker_stream(
    stream_id: u32,
    ws_url: Arc<String>,
    worker_token: Arc<String>,
    host: String,
    port: u16,
    mut ws_rx: mpsc::Receiver<Vec<u8>>,
    streams: StreamMap,
    pending_acks: AckMap,
) {
    let deliver_ack = |acks: &AckMap, status: u8, msg: String| {
        let acks = Arc::clone(acks);
        async move {
            if let Some(tx) = acks.lock().await.remove(&stream_id) {
                let _ = tx.send((status, msg));
            }
        }
    };

    let mut req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => {
            deliver_ack(
                &pending_acks,
                STATUS_GENERAL_FAILURE,
                format!("invalid WS request: {e}"),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };
    let auth_val = match http::HeaderValue::from_str(&format!("Bearer {}", worker_token.as_str())) {
        Ok(v) => v,
        Err(e) => {
            deliver_ack(
                &pending_acks,
                STATUS_GENERAL_FAILURE,
                format!("invalid worker token header: {e}"),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };
    req.headers_mut()
        .insert(http::header::AUTHORIZATION, auth_val);

    let ws_stream = match tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::connect_async(req),
    )
    .await
    {
        Ok(Ok((ws, _resp))) => ws,
        Ok(Err(e)) => {
            warn!(stream_id, target = %format!("{host}:{port}"), error = %e, "CF Worker WS connect failed");
            deliver_ack(
                &pending_acks,
                STATUS_HOST_UNREACHABLE,
                format!("worker connect failed: {e}"),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
        Err(_) => {
            deliver_ack(
                &pending_acks,
                STATUS_HOST_UNREACHABLE,
                "worker connect timeout".into(),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };

    let (mut ws_sink, mut ws_source) = ws_stream.split();

    let open_frame = match encode_ws_open_frame(&host, port, &[]) {
        Ok(f) => f,
        Err(e) => {
            deliver_ack(&pending_acks, STATUS_GENERAL_FAILURE, e.to_string()).await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };

    if let Err(e) = ws_sink.send(WsMessage::Binary(open_frame.into())).await {
        deliver_ack(
            &pending_acks,
            STATUS_HOST_UNREACHABLE,
            format!("WS open send failed: {e}"),
        )
        .await;
        streams.lock().await.remove(&stream_id);
        return;
    }

    // Await first binary ACK frame from Worker
    let ack_res = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(item) = ws_source.next().await {
            match item {
                Ok(WsMessage::Binary(bytes)) => return Ok(decode_open_ack(&bytes)),
                Ok(WsMessage::Ping(p)) => {
                    let _ = ws_sink.send(WsMessage::Pong(p)).await;
                }
                Ok(WsMessage::Close(_)) => {
                    return Err(anyhow!("worker closed WebSocket before ACK"));
                }
                Ok(_) => {}
                Err(e) => return Err(anyhow!("WS read error awaiting ACK: {e}")),
            }
        }
        Err(anyhow!("worker EOF before ACK"))
    })
    .await;

    let (status, msg) = match ack_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => (STATUS_HOST_UNREACHABLE, e.to_string()),
        Err(_) => (STATUS_HOST_UNREACHABLE, "worker ACK timeout".into()),
    };

    deliver_ack(&pending_acks, status, msg).await;
    if status != STATUS_OK {
        let _ = ws_sink.close().await;
        streams.lock().await.remove(&stream_id);
        return;
    }

    // Bidirectional TCP <-> WebSocket pump
    loop {
        tokio::select! {
            maybe_out = ws_rx.recv() => {
                match maybe_out {
                    Some(data) => {
                        if ws_sink.send(WsMessage::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
            }
            maybe_in = ws_source.next() => {
                match maybe_in {
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        let tx = streams.lock().await.get(&stream_id).cloned();
                        if let Some(tx) = tx {
                            if tx.send(bytes.to_vec()).await.is_err() {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        if ws_sink.send(WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }

    streams.lock().await.remove(&stream_id);
}

/// Run the local mixed SOCKS5 + HTTP/HTTPS proxy listener over a standard Shadowsocks AEAD
/// (`aes-256-gcm`) WebSocket exit (`wss://<host>/ss`, `v2ray-plugin` / SIP003 compatible).
pub async fn run_proxy_client_ss_ws(
    ss_ws_url: String,
    password: String,
    listen_addr: SocketAddr,
    auth: Option<ProxyAuth>,
) -> Result<()> {
    let ws_url = crate::ss_ws::normalize_ss_ws_url(&ss_ws_url)?;
    let pass = password.trim().to_string();
    ensure!(
        !pass.is_empty(),
        "--ss-password (or SHARDVEIL_SS_PASSWORD) is required with --ss-ws"
    );
    let master_key = crate::ss_ws::evp_bytes_to_key(&pass);

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind proxy-client on {listen_addr}"))?;
    let bound = listener.local_addr().unwrap_or(listen_addr);

    info!(
        listen = %bound,
        ss_ws = %ws_url,
        auth_enabled = auth.is_some(),
        "ShardVeil Shadowsocks-over-WS (Entry 1C, aes-256-gcm) listening"
    );
    println!("ShardVeil Shadowsocks-over-WS Proxy (Entry 1C, aes-256-gcm) listening on {bound}");
    println!("  SS-WS Exit         : {ws_url}");
    println!("  SOCKS5 (remote DNS): export ALL_PROXY=socks5h://{bound}");
    println!("  HTTP / HTTPS Proxy : export HTTPS_PROXY=http://{bound} HTTP_PROXY=http://{bound}");

    let (out_tx, out_rx) = mpsc::channel::<ProxyFrame>(512);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_acks: AckMap = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));
    let auth_arc = auth.map(Arc::new);

    let dispatcher_task = tokio::spawn(run_ss_ws_dispatcher(
        Arc::new(ws_url),
        master_key,
        out_rx,
        Arc::clone(&streams),
        Arc::clone(&pending_acks),
    ));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (socket, peer_addr) = accept_res?;
                let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
                let out_tx_c = out_tx.clone();
                let streams_c = Arc::clone(&streams);
                let acks_c = Arc::clone(&pending_acks);
                let auth_c = auth_arc.clone();

                tokio::spawn(async move {
                    if let Err(e) = handle_local_proxy_connection(
                        stream_id,
                        socket,
                        peer_addr,
                        out_tx_c,
                        streams_c,
                        acks_c,
                        auth_c,
                    )
                    .await
                    {
                        debug!(stream_id, peer = %peer_addr, error = %e, "local SS-WS proxy stream closed");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Stopping SS-WS proxy-client...");
                break;
            }
        }
    }

    dispatcher_task.abort();
    Ok(())
}

async fn run_ss_ws_dispatcher(
    ws_url: Arc<String>,
    master_key: [u8; crate::ss_ws::SS_KEY_LEN],
    mut out_rx: mpsc::Receiver<ProxyFrame>,
    streams: StreamMap,
    pending_acks: AckMap,
) {
    let mut ws_writers: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();

    while let Some(frame) = out_rx.recv().await {
        match frame.op {
            OP_PROXY_OPEN => {
                let (host, port) = match decode_open_target(&frame.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(ack_tx) = pending_acks.lock().await.remove(&frame.stream_id) {
                            let _ = ack_tx.send((STATUS_GENERAL_FAILURE, e.to_string()));
                        }
                        continue;
                    }
                };
                let (ws_tx, ws_rx) = mpsc::channel::<Vec<u8>>(256);
                ws_writers.insert(frame.stream_id, ws_tx);

                let url_c = Arc::clone(&ws_url);
                let streams_c = Arc::clone(&streams);
                let acks_c = Arc::clone(&pending_acks);
                let sid = frame.stream_id;

                tokio::spawn(async move {
                    run_ss_ws_stream(sid, url_c, master_key, host, port, ws_rx, streams_c, acks_c)
                        .await;
                });
            }
            OP_DATA => {
                if let Some(tx) = ws_writers.get(&frame.stream_id).cloned()
                    && tx.send(frame.payload).await.is_err()
                {
                    ws_writers.remove(&frame.stream_id);
                }
            }
            OP_CLOSE => {
                ws_writers.remove(&frame.stream_id);
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ss_ws_stream(
    stream_id: u32,
    ws_url: Arc<String>,
    master_key: [u8; crate::ss_ws::SS_KEY_LEN],
    host: String,
    port: u16,
    mut ws_rx: mpsc::Receiver<Vec<u8>>,
    streams: StreamMap,
    pending_acks: AckMap,
) {
    let deliver_ack = |acks: &AckMap, status: u8, msg: String| {
        let acks = Arc::clone(acks);
        async move {
            if let Some(tx) = acks.lock().await.remove(&stream_id) {
                let _ = tx.send((status, msg));
            }
        }
    };

    let req = match ws_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(e) => {
            deliver_ack(
                &pending_acks,
                STATUS_GENERAL_FAILURE,
                format!("invalid SS-WS request: {e}"),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };

    let ws_stream = match tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::connect_async(req),
    )
    .await
    {
        Ok(Ok((ws, _resp))) => ws,
        Ok(Err(e)) => {
            warn!(stream_id, target = %format!("{host}:{port}"), error = %e, "SS-WS connect failed");
            deliver_ack(
                &pending_acks,
                STATUS_HOST_UNREACHABLE,
                format!("SS-WS connect failed: {e}"),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
        Err(_) => {
            deliver_ack(
                &pending_acks,
                STATUS_HOST_UNREACHABLE,
                "SS-WS connect timeout".into(),
            )
            .await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };

    let (mut ws_sink, mut ws_source) = ws_stream.split();
    let mut encoder = crate::ss_ws::SsAeadEncoder::new(&master_key);
    let mut decoder = crate::ss_ws::SsAeadDecoder::new(master_key);

    // Send encrypted SOCKS5 target header immediately so the exit node starts dialing right away
    let target_hdr = match crate::ss_ws::encode_socks5_address(&host, port) {
        Ok(h) => h,
        Err(e) => {
            deliver_ack(&pending_acks, STATUS_GENERAL_FAILURE, e.to_string()).await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };
    let first_wire = match encoder.encode(&target_hdr) {
        Ok(w) => w,
        Err(e) => {
            deliver_ack(&pending_acks, STATUS_GENERAL_FAILURE, e.to_string()).await;
            streams.lock().await.remove(&stream_id);
            return;
        }
    };
    if let Err(e) = ws_sink.send(WsMessage::Binary(first_wire.into())).await {
        deliver_ack(
            &pending_acks,
            STATUS_HOST_UNREACHABLE,
            format!("SS-WS header send failed: {e}"),
        )
        .await;
        streams.lock().await.remove(&stream_id);
        return;
    }

    // Standard Shadowsocks is optimistic (no server-side Open ACK)
    deliver_ack(&pending_acks, STATUS_OK, String::new()).await;

    loop {
        tokio::select! {
            maybe_out = ws_rx.recv() => {
                match maybe_out {
                    Some(data) => {
                        if data.is_empty() {
                            continue;
                        }
                        let Ok(wire) = encoder.encode(&data) else {
                            break;
                        };
                        if ws_sink.send(WsMessage::Binary(wire.into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
            }
            maybe_in = ws_source.next() => {
                match maybe_in {
                    Some(Ok(WsMessage::Binary(bytes))) => {
                        let Ok(chunks) = decoder.feed(&bytes) else {
                            warn!(stream_id, "SS-WS AEAD decode failed (wrong password or tampered frame)");
                            break;
                        };
                        let tx = streams.lock().await.get(&stream_id).cloned();
                        let Some(tx) = tx else {
                            break;
                        };
                        for plain in chunks {
                            if tx.send(plain).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        if ws_sink.send(WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }

    streams.lock().await.remove(&stream_id);
}

#[derive(Clone)]
struct SsWsServerState {
    master_key: [u8; crate::ss_ws::SS_KEY_LEN],
    policy: Arc<ProxyServerPolicy>,
    ws_path: String,
}

/// Run a self-hosted standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`v2ray-plugin` /
/// SIP003) exit server.
///
/// Serves:
/// - `GET /_shardveil/healthz` -> JSON health check compatible with `shardveil-desktop` and Apple app probes
/// - `GET <ws_path>` (default `/ss`) -> WebSocket upgrade tunneling Shadowsocks AEAD streams
///
/// Deploy behind Caddy / Nginx TLS (or Cloudflare Tunnel / custom TLS terminator) for `wss://.../ss`.
pub async fn run_ss_ws_server(
    listen_addr: SocketAddr,
    ws_path: String,
    password: String,
    policy: ProxyServerPolicy,
) -> Result<()> {
    use axum::extract::{State, ws::WebSocketUpgrade};
    use axum::response::IntoResponse;
    use axum::{Json, Router, routing::get};

    let pass = password.trim().to_string();
    ensure!(
        !pass.is_empty(),
        "--ss-password (or SHARDVEIL_SS_PASSWORD) is required for ss-server"
    );
    let normalized_path = if ws_path.trim().is_empty() {
        "/ss".to_string()
    } else if ws_path.trim().starts_with('/') {
        ws_path.trim().to_string()
    } else {
        format!("/{}", ws_path.trim())
    };
    let state = SsWsServerState {
        master_key: crate::ss_ws::evp_bytes_to_key(&pass),
        policy: Arc::new(policy),
        ws_path: normalized_path.clone(),
    };

    let app = Router::new()
        .route(
            "/_shardveil/healthz",
            get(|State(st): State<SsWsServerState>| async move {
                Json(serde_json::json!({
                    "ok": true,
                    "service": "shardveil-ss-server",
                    "entry_1c_ss_ws_enabled": true,
                    "ss_path": st.ws_path,
                    "cipher": crate::ss_ws::SS_CIPHER,
                }))
            }),
        )
        .route(
            &normalized_path,
            get(
                |ws: WebSocketUpgrade, State(st): State<SsWsServerState>| async move {
                    ws.on_upgrade(move |socket| handle_ss_ws_server_socket(socket, st))
                        .into_response()
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind ss-server on {listen_addr}"))?;
    let bound = listener.local_addr().unwrap_or(listen_addr);

    info!(
        listen = %bound,
        path = %normalized_path,
        "ShardVeil self-hosted SS-over-WS (Entry 1C, aes-256-gcm) server listening"
    );
    println!("ShardVeil SS-over-WS Exit Server (Entry 1C, aes-256-gcm) listening on {bound}");
    println!("  WebSocket Path     : ws://{bound}{normalized_path}");
    println!("  Health Check       : http://{bound}/_shardveil/healthz");
    println!(
        "  Tip                : Put Caddy / Nginx TLS in front for wss://<your-domain>{normalized_path}"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("Stopping ss-server...");
        })
        .await?;
    Ok(())
}

async fn handle_ss_ws_server_socket(socket: axum::extract::ws::WebSocket, state: SsWsServerState) {
    use axum::extract::ws::Message as AxumWsMsg;

    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut decoder = crate::ss_ws::SsAeadDecoder::new(state.master_key);
    let mut encoder = crate::ss_ws::SsAeadEncoder::new(&state.master_key);
    let mut head_plain: Vec<u8> = Vec::new();

    // 1. Read & authenticate first Shadowsocks AEAD chunk(s) until SOCKS5 target header completes
    let (host, port, consumed) = loop {
        let Some(item) = ws_rx.next().await else {
            return;
        };
        let bytes = match item {
            Ok(AxumWsMsg::Binary(b)) => b,
            Ok(AxumWsMsg::Ping(p)) => {
                let _ = ws_tx.send(AxumWsMsg::Pong(p)).await;
                continue;
            }
            Ok(AxumWsMsg::Close(_)) | Err(_) => return,
            Ok(_) => continue,
        };
        let chunks = match decoder.feed(&bytes) {
            Ok(c) => c,
            Err(e) => {
                debug!(error = %e, "ss-server AEAD auth failed; silently dropping connection");
                return;
            }
        };
        for c in chunks {
            head_plain.extend_from_slice(&c);
        }
        match crate::ss_ws::decode_socks5_address(&head_plain) {
            Ok(Some(parsed)) => break parsed,
            Ok(None) => {
                if head_plain.len() > 512 {
                    return;
                }
            }
            Err(e) => {
                debug!(error = %e, "ss-server invalid SOCKS5 target header");
                return;
            }
        }
    };

    // 2. Enforce ProxyServerPolicy (allowlist, denylist, SSRF block_private)
    if let Err(reason) = state.policy.check_host_name(&host) {
        warn!(host = %host, port, reason = %reason, "ss-server blocked target host");
        return;
    }
    let resolved: Vec<SocketAddr> = match tokio::time::timeout(
        state.policy.connect_timeout,
        lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect(),
        _ => {
            debug!(host = %host, port, "ss-server DNS lookup failed");
            return;
        }
    };
    let mut allowed_addrs = Vec::new();
    for addr in resolved {
        if state.policy.check_ip(addr.ip()).is_ok() {
            allowed_addrs.push(addr);
        }
    }
    if allowed_addrs.is_empty() {
        warn!(host = %host, port, "ss-server blocked all resolved IPs by policy");
        return;
    }

    let mut tcp_opt: Option<TcpStream> = None;
    for addr in allowed_addrs {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(state.policy.connect_timeout, TcpStream::connect(addr)).await
        {
            let _ = stream.set_nodelay(true);
            tcp_opt = Some(stream);
            break;
        }
    }
    let Some(mut tcp) = tcp_opt else {
        debug!(host = %host, port, "ss-server TCP dial failed");
        return;
    };

    // Forward any trailing plaintext piggybacked after the SOCKS5 address header
    if consumed < head_plain.len() && tcp.write_all(&head_plain[consumed..]).await.is_err() {
        return;
    }

    // 3. Bidirectional TCP <-> Shadowsocks AEAD WebSocket pump
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let mut read_buf = vec![0u8; 16 * 1024];

    loop {
        tokio::select! {
            n_res = tcp_r.read(&mut read_buf) => {
                match n_res {
                    Ok(0) | Err(_) => {
                        let _ = ws_tx.send(AxumWsMsg::Close(None)).await;
                        break;
                    }
                    Ok(n) => {
                        let Ok(wire) = encoder.encode(&read_buf[..n]) else {
                            break;
                        };
                        if ws_tx.send(AxumWsMsg::Binary(wire.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            ws_item = ws_rx.next() => {
                match ws_item {
                    Some(Ok(AxumWsMsg::Binary(b))) => {
                        let Ok(chunks) = decoder.feed(&b) else {
                            break;
                        };
                        for plain in chunks {
                            if tcp_w.write_all(&plain).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(Ok(AxumWsMsg::Ping(p))) => {
                        if ws_tx.send(AxumWsMsg::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMsg::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// Run the remote covert traffic proxy exit server (`proxy-server`).
/// Polls `rx_ch` (`<ns>/proxy-c2s`), dials requested targets with remote DNS, and replies on `tx_ch` (`<ns>/proxy-s2c`).
pub async fn run_proxy_server(
    rx_ch: Arc<ShardVeilChannel>,
    tx_ch: Arc<ShardVeilChannel>,
    policy: ProxyServerPolicy,
) -> Result<()> {
    let policy = Arc::new(policy);
    info!(
        block_private = policy.block_private,
        allow_hosts = ?policy.allow_hosts,
        deny_hosts = ?policy.deny_hosts,
        "ShardVeil E2E covert traffic proxy exit server running"
    );
    println!(
        "ShardVeil Covert Traffic Proxy exit server ready (block_private={}, allow_hosts={}, deny_hosts={})",
        policy.block_private,
        policy.allow_hosts.len(),
        policy.deny_hosts.len()
    );

    let (out_tx, out_rx) = mpsc::channel::<ProxyFrame>(512);
    let streams: StreamMap = Arc::new(Mutex::new(HashMap::new()));
    let tx_task = tokio::spawn(run_s3_tx_loop(tx_ch, out_rx));

    // Ignore stale proxy epochs from prior sessions
    let mut cursor = rx_ch
        .inspect_idex()
        .await?
        .map(|i| i.document.current.epoch)
        .unwrap_or(0);
    let mut last_etag: Option<String> = None;
    let mut idle_polls = 0u32;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Stopping proxy-server...");
                break;
            }
            res = rx_ch.receive_since(cursor, last_etag.as_deref()) => {
                match res {
                    Ok((envelopes, new_cursor, new_etag, _)) => {
                        cursor = new_cursor;
                        last_etag = new_etag;
                        if envelopes.is_empty() {
                            idle_polls = idle_polls.saturating_add(1);
                            let delay = rx_ch.options().pacing.sample_poll_delay(idle_polls);
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        idle_polls = 0;
                        for env in envelopes {
                            if env.message.kind != MessageKind::TunnelData
                                && env.message.kind != MessageKind::TunnelControl
                            {
                                continue;
                            }
                            let Ok(frames) = decode_batch(&env.message.body) else {
                                warn!(epoch = env.epoch, "Malformed proxy batch ignored");
                                continue;
                            };
                            for frame in frames {
                                match frame.op {
                                    OP_PROXY_OPEN => {
                                        let sid = frame.stream_id;
                                        let out_tx_c = out_tx.clone();
                                        let streams_c = Arc::clone(&streams);
                                        let policy_c = Arc::clone(&policy);
                                        tokio::spawn(async move {
                                            handle_remote_open(sid, &frame.payload, out_tx_c, streams_c, policy_c).await;
                                        });
                                    }
                                    OP_DATA => {
                                        let sender = streams.lock().await.get(&frame.stream_id).cloned();
                                        if let Some(s) = sender {
                                            let _ = s.send(frame.payload).await;
                                        }
                                    }
                                    OP_CLOSE => {
                                        streams.lock().await.remove(&frame.stream_id);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "proxy-server poll error");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }
    }

    tx_task.abort();
    Ok(())
}

async fn handle_remote_open(
    stream_id: u32,
    payload: &[u8],
    out_tx: mpsc::Sender<ProxyFrame>,
    streams: StreamMap,
    policy: Arc<ProxyServerPolicy>,
) {
    let (host, port) = match decode_open_target(payload) {
        Ok(v) => v,
        Err(e) => {
            let _ = out_tx
                .send(ProxyFrame {
                    op: OP_PROXY_OPEN_ACK,
                    stream_id,
                    payload: encode_open_ack(STATUS_GENERAL_FAILURE, &e.to_string()),
                })
                .await;
            return;
        }
    };

    if let Err(reason) = policy.check_host_name(&host) {
        warn!(stream_id, host = %host, port, reason = %reason, "Proxy destination blocked by policy");
        let _ = out_tx
            .send(ProxyFrame {
                op: OP_PROXY_OPEN_ACK,
                stream_id,
                payload: encode_open_ack(STATUS_NOT_ALLOWED, &reason),
            })
            .await;
        return;
    }

    // Remote DNS resolution (prevents local DNS leaks & enables IP-level SSRF filtering)
    let resolved: Vec<SocketAddr> = match tokio::time::timeout(
        policy.connect_timeout,
        lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.collect(),
        Ok(Err(e)) => {
            warn!(stream_id, host = %host, port, error = %e, "Proxy DNS lookup failed");
            let _ = out_tx
                .send(ProxyFrame {
                    op: OP_PROXY_OPEN_ACK,
                    stream_id,
                    payload: encode_open_ack(STATUS_HOST_UNREACHABLE, &format!("DNS failed: {e}")),
                })
                .await;
            return;
        }
        Err(_) => {
            let _ = out_tx
                .send(ProxyFrame {
                    op: OP_PROXY_OPEN_ACK,
                    stream_id,
                    payload: encode_open_ack(STATUS_HOST_UNREACHABLE, "DNS lookup timed out"),
                })
                .await;
            return;
        }
    };

    if resolved.is_empty() {
        let _ = out_tx
            .send(ProxyFrame {
                op: OP_PROXY_OPEN_ACK,
                stream_id,
                payload: encode_open_ack(STATUS_HOST_UNREACHABLE, "DNS returned no addresses"),
            })
            .await;
        return;
    }

    for addr in &resolved {
        if let Err(reason) = policy.check_ip(addr.ip()) {
            warn!(stream_id, host = %host, ip = %addr.ip(), "Proxy destination IP blocked");
            let _ = out_tx
                .send(ProxyFrame {
                    op: OP_PROXY_OPEN_ACK,
                    stream_id,
                    payload: encode_open_ack(STATUS_NOT_ALLOWED, &reason),
                })
                .await;
            return;
        }
    }

    // Dial validated resolved addresses in order
    let mut last_io_err: Option<std::io::Error> = None;
    let mut connected_sock = None;
    for addr in resolved {
        match tokio::time::timeout(policy.connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(sock)) => {
                let _ = sock.set_nodelay(true);
                connected_sock = Some((sock, addr));
                break;
            }
            Ok(Err(e)) => last_io_err = Some(e),
            Err(_) => {
                last_io_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connect timeout",
                ));
            }
        }
    }

    let Some((sock, dialed_addr)) = connected_sock else {
        let status = match last_io_err.as_ref().map(|e| e.kind()) {
            Some(std::io::ErrorKind::ConnectionRefused) => STATUS_CONN_REFUSED,
            _ => STATUS_HOST_UNREACHABLE,
        };
        let msg = last_io_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "connect failed".into());
        warn!(stream_id, host = %host, port, error = %msg, "Proxy dial failed");
        let _ = out_tx
            .send(ProxyFrame {
                op: OP_PROXY_OPEN_ACK,
                stream_id,
                payload: encode_open_ack(status, &msg),
            })
            .await;
        return;
    };

    info!(stream_id, host = %host, port, dialed = %dialed_addr, "Proxy stream connected");
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    // Register stream BEFORE sending ACK so immediately pipelined data is never dropped
    streams.lock().await.insert(stream_id, in_tx);

    let _ = out_tx
        .send(ProxyFrame {
            op: OP_PROXY_OPEN_ACK,
            stream_id,
            payload: encode_open_ack(STATUS_OK, ""),
        })
        .await;

    spawn_tcp_bridge(stream_id, sock, in_rx, out_tx, streams);
}

// MARK: - Local Mixed Protocol Handler (SOCKS5 + HTTP/HTTPS)

async fn handle_local_proxy_connection(
    stream_id: u32,
    mut socket: TcpStream,
    peer_addr: SocketAddr,
    out_tx: mpsc::Sender<ProxyFrame>,
    streams: StreamMap,
    pending_acks: AckMap,
    auth: Option<Arc<ProxyAuth>>,
) -> Result<()> {
    let _ = socket.set_nodelay(true);

    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, socket.read_exact(&mut first))
        .await
        .context("proxy handshake timeout")??;

    if first[0] == 0x05 {
        handle_socks5(
            stream_id,
            socket,
            peer_addr,
            out_tx,
            streams,
            pending_acks,
            auth,
        )
        .await
    } else {
        handle_http_proxy(
            stream_id,
            first[0],
            socket,
            peer_addr,
            out_tx,
            streams,
            pending_acks,
            auth,
        )
        .await
    }
}

async fn open_remote_stream(
    stream_id: u32,
    host: &str,
    port: u16,
    out_tx: &mpsc::Sender<ProxyFrame>,
    streams: &StreamMap,
    pending_acks: &AckMap,
) -> Result<Result<mpsc::Receiver<Vec<u8>>, (u8, String)>> {
    let (ack_tx, ack_rx) = oneshot::channel::<(u8, String)>();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);

    pending_acks.lock().await.insert(stream_id, ack_tx);
    streams.lock().await.insert(stream_id, in_tx);

    let open_payload = encode_open_target(host, port)?;
    if out_tx
        .send(ProxyFrame {
            op: OP_PROXY_OPEN,
            stream_id,
            payload: open_payload,
        })
        .await
        .is_err()
    {
        pending_acks.lock().await.remove(&stream_id);
        streams.lock().await.remove(&stream_id);
        bail!("S3 outbound channel closed");
    }

    match tokio::time::timeout(OPEN_ACK_TIMEOUT, ack_rx).await {
        Ok(Ok((STATUS_OK, _))) => Ok(Ok(in_rx)),
        Ok(Ok((status, msg))) => {
            streams.lock().await.remove(&stream_id);
            Ok(Err((status, msg)))
        }
        Ok(Err(_)) | Err(_) => {
            pending_acks.lock().await.remove(&stream_id);
            streams.lock().await.remove(&stream_id);
            let _ = out_tx
                .send(ProxyFrame {
                    op: OP_CLOSE,
                    stream_id,
                    payload: Vec::new(),
                })
                .await;
            Ok(Err((
                STATUS_HOST_UNREACHABLE,
                "timed out waiting for remote proxy-server ACK".into(),
            )))
        }
    }
}

async fn handle_socks5(
    stream_id: u32,
    mut socket: TcpStream,
    peer_addr: SocketAddr,
    out_tx: mpsc::Sender<ProxyFrame>,
    streams: StreamMap,
    pending_acks: AckMap,
    auth: Option<Arc<ProxyAuth>>,
) -> Result<()> {
    // 1. Greeting: VER(already read=0x05) NMETHODS METHODS[NMETHODS]
    let mut nmethods = [0u8; 1];
    socket.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    socket.read_exact(&mut methods).await?;

    if let Some(expected_auth) = auth {
        if !methods.contains(&0x02) {
            socket.write_all(&[0x05, 0xFF]).await?;
            bail!("SOCKS5 client does not support username/password auth");
        }
        socket.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 subnegotiation: VER(0x01) ULEN UNAME PLEN PASSWD
        let mut hdr = [0u8; 2];
        socket.read_exact(&mut hdr).await?;
        ensure!(hdr[0] == 0x01, "invalid SOCKS5 auth subnegotiation version");
        let mut ubuf = vec![0u8; hdr[1] as usize];
        socket.read_exact(&mut ubuf).await?;
        let mut plen = [0u8; 1];
        socket.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; plen[0] as usize];
        socket.read_exact(&mut pbuf).await?;

        let user = String::from_utf8_lossy(&ubuf);
        let pass = String::from_utf8_lossy(&pbuf);
        if !expected_auth.verify(&user, &pass) {
            socket.write_all(&[0x01, 0x01]).await?;
            bail!("SOCKS5 authentication failed");
        }
        socket.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&0x00) {
            socket.write_all(&[0x05, 0xFF]).await?;
            bail!("SOCKS5 client does not support NO AUTH");
        }
        socket.write_all(&[0x05, 0x00]).await?;
    }

    // 2. Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let mut req_hdr = [0u8; 4];
    socket.read_exact(&mut req_hdr).await?;
    ensure!(req_hdr[0] == 0x05, "invalid SOCKS5 request version");
    if req_hdr[1] != 0x01 {
        // Command not supported (only TCP CONNECT 0x01)
        socket
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        bail!("unsupported SOCKS5 command 0x{:02x}", req_hdr[1]);
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            socket.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            socket.read_exact(&mut dlen).await?;
            let mut dbuf = vec![0u8; dlen[0] as usize];
            socket.read_exact(&mut dbuf).await?;
            String::from_utf8(dbuf).context("SOCKS5 domain is not UTF-8")?
        }
        0x04 => {
            let mut b = [0u8; 16];
            socket.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        other => {
            socket
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            bail!("unsupported SOCKS5 ATYP 0x{other:02x}");
        }
    };

    let mut port_buf = [0u8; 2];
    socket.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    info!(stream_id, peer = %peer_addr, target = %format!("{host}:{port}"), "SOCKS5 CONNECT");

    match open_remote_stream(stream_id, &host, port, &out_tx, &streams, &pending_acks).await? {
        Ok(in_rx) => {
            socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            spawn_tcp_bridge(stream_id, socket, in_rx, out_tx, streams);
            Ok(())
        }
        Err((status, msg)) => {
            let socks_rep = match status {
                STATUS_NOT_ALLOWED => 0x02,
                STATUS_HOST_UNREACHABLE => 0x04,
                STATUS_CONN_REFUSED => 0x05,
                _ => 0x01,
            };
            let _ = socket
                .write_all(&[0x05, socks_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("SOCKS5 remote connect to {host}:{port} failed: {msg}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_proxy(
    stream_id: u32,
    first_byte: u8,
    mut socket: TcpStream,
    peer_addr: SocketAddr,
    out_tx: mpsc::Sender<ProxyFrame>,
    streams: StreamMap,
    pending_acks: AckMap,
    auth: Option<Arc<ProxyAuth>>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    buf.push(first_byte);

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        ensure!(
            buf.len() < MAX_HTTP_HEADER_BYTES,
            "HTTP proxy header exceeded {MAX_HTTP_HEADER_BYTES} bytes"
        );
        let mut tmp = [0u8; 2048];
        let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, socket.read(&mut tmp))
            .await
            .context("HTTP proxy header read timeout")??;
        ensure!(n > 0, "EOF before HTTP proxy header completed");
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let leftover = buf[header_end..].to_vec();
    let header_str = std::str::from_utf8(header_bytes).context("HTTP proxy header not UTF-8")?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().context("missing HTTP request line")?;
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().context("missing HTTP method")?;
    let target = req_parts.next().context("missing HTTP request target")?;
    let version = req_parts.next().unwrap_or("HTTP/1.1");

    // Verify optional Proxy-Authorization header
    if let Some(expected_auth) = auth {
        let mut authed = false;
        for line in header_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("proxy-authorization")
                && expected_auth.verify_basic_header(v)
            {
                authed = true;
                break;
            }
        }
        if !authed {
            socket
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ShardVeil\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            bail!("HTTP proxy authentication failed");
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_connect_authority(target)?;
        info!(stream_id, peer = %peer_addr, target = %format!("{host}:{port}"), "HTTP CONNECT");

        match open_remote_stream(stream_id, &host, port, &out_tx, &streams, &pending_acks).await? {
            Ok(in_rx) => {
                socket
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !leftover.is_empty() {
                    let _ = out_tx
                        .send(ProxyFrame {
                            op: OP_DATA,
                            stream_id,
                            payload: leftover,
                        })
                        .await;
                }
                spawn_tcp_bridge(stream_id, socket, in_rx, out_tx, streams);
                Ok(())
            }
            Err((status, msg)) => {
                let resp = if status == STATUS_NOT_ALLOWED {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = socket.write_all(resp.as_bytes()).await;
                bail!("HTTP CONNECT to {host}:{port} failed: {msg}");
            }
        }
    } else {
        // Plain HTTP proxy request: rewrite absolute URI -> origin-form & strip hop-by-hop proxy headers
        let (host, port, rewritten) =
            rewrite_http_proxy_request(method, target, version, header_str)?;
        info!(stream_id, peer = %peer_addr, target = %format!("{host}:{port}"), method = %method, "HTTP Proxy");

        match open_remote_stream(stream_id, &host, port, &out_tx, &streams, &pending_acks).await? {
            Ok(in_rx) => {
                let mut initial_payload = rewritten.into_bytes();
                initial_payload.extend_from_slice(&leftover);
                let _ = out_tx
                    .send(ProxyFrame {
                        op: OP_DATA,
                        stream_id,
                        payload: initial_payload,
                    })
                    .await;
                spawn_tcp_bridge(stream_id, socket, in_rx, out_tx, streams);
                Ok(())
            }
            Err((status, msg)) => {
                let resp = if status == STATUS_NOT_ALLOWED {
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = socket.write_all(resp.as_bytes()).await;
                bail!("HTTP proxy to {host}:{port} failed: {msg}");
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_connect_authority(authority: &str) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 CONNECT authority '{authority}'"))?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .with_context(|| format!("invalid port in '{authority}'"))?
        } else {
            443
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .with_context(|| format!("invalid port in '{authority}'"))?;
        ensure!(!host.is_empty(), "empty host in '{authority}'");
        Ok((host.to_string(), port))
    } else {
        ensure!(!trimmed.is_empty(), "empty CONNECT authority");
        Ok((trimmed.to_string(), 443))
    }
}

fn rewrite_http_proxy_request(
    method: &str,
    target: &str,
    version: &str,
    full_header: &str,
) -> Result<(String, u16, String)> {
    let (host, port, origin_path, host_hdr_value) = if target.starts_with("http://")
        || target.starts_with("https://")
    {
        let parsed = Url::parse(target).with_context(|| format!("invalid proxy URL '{target}'"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("proxy URL missing host"))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let host_hdr = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        (host, port, path, host_hdr)
    } else {
        // Fallback: origin-form request carrying Host header
        let host_val = full_header
            .split("\r\n")
            .skip(1)
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .ok_or_else(|| anyhow!("HTTP proxy request missing absolute URI and Host header"))?;
        let (h, p) = if host_val.contains(':') {
            parse_connect_authority(&host_val)?
        } else {
            (host_val.clone(), 80)
        };
        (h, p, target.to_string(), host_val)
    };

    let mut out = format!("{method} {origin_path} {version}\r\n");
    let mut saw_host = false;
    for line in full_header.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            if lk == "proxy-connection" || lk == "proxy-authorization" || lk == "connection" {
                continue;
            }
            if lk == "host" {
                saw_host = true;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !saw_host {
        out.push_str(&format!("Host: {host_hdr_value}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((host, port, out))
}

// MARK: - Shared S3 TX / RX Loops & Bidirectional TCP Bridge

async fn run_client_rx_loop(rx_ch: Arc<ShardVeilChannel>, streams: StreamMap, acks: AckMap) {
    let mut cursor = rx_ch
        .inspect_idex()
        .await
        .ok()
        .flatten()
        .map(|i| i.document.current.epoch)
        .unwrap_or(0);
    let mut last_etag: Option<String> = None;
    let mut idle_polls = 0u32;

    loop {
        match rx_ch.receive_since(cursor, last_etag.as_deref()).await {
            Ok((envelopes, new_cursor, new_etag, _)) => {
                cursor = new_cursor;
                last_etag = new_etag;
                if envelopes.is_empty() {
                    idle_polls = idle_polls.saturating_add(1);
                    let delay = rx_ch.options().pacing.sample_poll_delay(idle_polls);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                idle_polls = 0;
                for env in envelopes {
                    if let Ok(frames) = decode_batch(&env.message.body) {
                        for frame in frames {
                            match frame.op {
                                OP_PROXY_OPEN_ACK => {
                                    let (status, msg) = decode_open_ack(&frame.payload);
                                    if let Some(tx) = acks.lock().await.remove(&frame.stream_id) {
                                        let _ = tx.send((status, msg));
                                    }
                                }
                                OP_DATA => {
                                    let tx = streams.lock().await.get(&frame.stream_id).cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx.send(frame.payload).await;
                                    }
                                }
                                OP_CLOSE => {
                                    streams.lock().await.remove(&frame.stream_id);
                                    if let Some(tx) = acks.lock().await.remove(&frame.stream_id) {
                                        let _ = tx
                                            .send((STATUS_GENERAL_FAILURE, "stream closed".into()));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "proxy-client poll error");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

async fn run_s3_tx_loop(tx_ch: Arc<ShardVeilChannel>, mut rx: mpsc::Receiver<ProxyFrame>) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        let mut total_bytes = batch[0].payload.len();
        let deadline = tokio::time::Instant::now() + COALESCE_WINDOW;

        while total_bytes < MAX_BATCH_BYTES {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(f)) => {
                    total_bytes += f.payload.len();
                    batch.push(f);
                }
                _ => break,
            }
        }

        let encoded = encode_batch(&batch);
        if let Err(e) = tx_ch.send(MessageKind::TunnelData, &encoded, vec![]).await {
            warn!(error = %e, frames = batch.len(), "S3 proxy batch send failed");
        }
    }
}

fn spawn_tcp_bridge(
    stream_id: u32,
    socket: TcpStream,
    mut from_s3: mpsc::Receiver<Vec<u8>>,
    to_s3: mpsc::Sender<ProxyFrame>,
    streams: StreamMap,
) {
    let (mut rd, mut wr) = socket.into_split();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = to_s3
                        .send(ProxyFrame {
                            op: OP_CLOSE,
                            stream_id,
                            payload: Vec::new(),
                        })
                        .await;
                    streams.lock().await.remove(&stream_id);
                    break;
                }
                Ok(n) => {
                    if to_s3
                        .send(ProxyFrame {
                            op: OP_DATA,
                            stream_id,
                            payload: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Some(chunk) = from_s3.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_target_and_ack_roundtrip() {
        let enc = encode_open_target("api.example.com", 443).unwrap();
        let (host, port) = decode_open_target(&enc).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 443);

        let ack = encode_open_ack(STATUS_NOT_ALLOWED, "blocked");
        assert_eq!(
            decode_open_ack(&ack),
            (STATUS_NOT_ALLOWED, "blocked".into())
        );
    }

    #[test]
    fn policy_checks_private_ips_and_host_globs() {
        let pol = ProxyServerPolicy {
            block_private: true,
            allow_hosts: vec!["*.example.com".into(), "github.com".into()],
            deny_hosts: vec!["secret.example.com".into()],
            connect_timeout: Duration::from_secs(5),
        };
        assert!(pol.check_host_name("api.example.com").is_ok());
        assert!(pol.check_host_name("github.com").is_ok());
        assert!(pol.check_host_name("secret.example.com").is_err());
        assert!(pol.check_host_name("other.org").is_err());

        assert!(
            pol.check_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
                .is_err()
        );
        assert!(
            pol.check_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
                .is_err()
        );
        assert!(
            pol.check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
                .is_err()
        );
        assert!(
            pol.check_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)))
                .is_err()
        );
        assert!(pol.check_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).is_ok());
        assert!(pol.check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_err());
    }

    #[test]
    fn http_connect_and_plain_http_proxy_rewrite() {
        assert_eq!(
            parse_connect_authority("github.com:443").unwrap(),
            ("github.com".into(), 443)
        );
        assert_eq!(
            parse_connect_authority("[2606:4700::1]:8443").unwrap(),
            ("2606:4700::1".into(), 8443)
        );

        let raw = "GET http://example.com:8080/hello?x=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nUser-Agent: test\r\n\r\n";
        let (h, p, rewritten) =
            rewrite_http_proxy_request("GET", "http://example.com:8080/hello?x=1", "HTTP/1.1", raw)
                .unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 8080);
        assert!(rewritten.starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
        assert!(!rewritten.contains("Proxy-Authorization"));
        assert!(!rewritten.contains("Proxy-Connection"));
        assert!(rewritten.contains("User-Agent: test\r\n"));
        assert!(rewritten.contains("Connection: close\r\n\r\n"));
    }

    #[test]
    fn proxy_auth_verifies_user_pass_and_basic_header() {
        let auth = ProxyAuth::parse("alice:s3cr3t").unwrap();
        assert!(auth.verify("alice", "s3cr3t"));
        assert!(!auth.verify("alice", "wrong"));
        let b64 = general_purpose::STANDARD.encode("alice:s3cr3t");
        assert!(auth.verify_basic_header(&format!("Basic {b64}")));
        assert!(!auth.verify_basic_header("Basic d3Jvbmc6d3Jvbmc="));
    }

    #[test]
    fn cf_worker_url_normalization_and_open_frame_format() {
        assert_eq!(
            normalize_cf_worker_ws_url("https://exit.example.com").unwrap(),
            "wss://exit.example.com/ws"
        );
        assert_eq!(
            normalize_cf_worker_ws_url("http://127.0.0.1:8787/").unwrap(),
            "ws://127.0.0.1:8787/ws"
        );
        assert_eq!(
            normalize_cf_worker_ws_url("wss://exit.example.com/custom").unwrap(),
            "wss://exit.example.com/custom"
        );
        assert!(normalize_cf_worker_ws_url("ftp://bad.example.com").is_err());

        let frame = encode_ws_open_frame("api.github.com", 443, b"GET /").unwrap();
        assert_eq!(frame[0], WS_OPEN_VERSION);
        assert_eq!(u16::from_be_bytes([frame[1], frame[2]]), 14);
        assert_eq!(&frame[3..17], b"api.github.com");
        assert_eq!(u16::from_be_bytes([frame[17], frame[18]]), 443);
        assert_eq!(&frame[19..], b"GET /");
    }
}

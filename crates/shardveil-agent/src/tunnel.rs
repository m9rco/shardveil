//! Full-Duplex End-to-End Encrypted TCP-over-S3 Covert Tunnel.
//!
//! Uses two directional ShardVeil S3 channels (`<namespace>/c2s` and `<namespace>/s2c`)
//! so arbitrary TCP streams (SSH, HTTP, socks, RPC) travel covertly through any S3 bucket
//! wrapped in U5SV1 double-AEAD + AONT + Codebook + 8-real/4-decoy shards + `.idex` CAS.

use anyhow::{Context, Result, bail, ensure};
use shardveil_core::transport::ShardVeilChannel;
use shardveil_core::u5sv1::MessageKind;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tracing::{info, warn};

const FRAME_OPEN: u8 = 0x01;
const FRAME_DATA: u8 = 0x02;
const FRAME_CLOSE: u8 = 0x03;

const COALESCE_WINDOW: Duration = Duration::from_millis(25);
const MAX_BATCH_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone)]
struct TunnelFrame {
    op: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

fn encode_batch(frames: &[TunnelFrame]) -> Vec<u8> {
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

fn decode_batch(raw: &[u8]) -> Result<Vec<TunnelFrame>> {
    ensure!(raw.len() >= 4, "tunnel batch too short");
    let count = u32::from_be_bytes(raw[0..4].try_into()?) as usize;
    let mut pos = 4usize;
    let mut frames = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        ensure!(pos + 9 <= raw.len(), "truncated tunnel frame header");
        let op = raw[pos];
        let stream_id = u32::from_be_bytes(raw[pos + 1..pos + 5].try_into()?);
        let len = u32::from_be_bytes(raw[pos + 5..pos + 9].try_into()?) as usize;
        pos += 9;
        ensure!(pos + len <= raw.len(), "truncated tunnel frame payload");
        let payload = raw[pos..pos + len].to_vec();
        pos += len;
        frames.push(TunnelFrame {
            op,
            stream_id,
            payload,
        });
    }
    Ok(frames)
}

/// Run the local entry listener (`tunnel-client`): accepts local TCP connections and forwards them
/// over S3 (`tx_ch` = `c2s`, `rx_ch` = `s2c`).
pub async fn run_tunnel_client(
    tx_ch: Arc<ShardVeilChannel>,
    rx_ch: Arc<ShardVeilChannel>,
    listen_addr: SocketAddr,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind tunnel-client on {listen_addr}"))?;
    info!(listen = %listen_addr, "ShardVeil E2E TCP-over-S3 tunnel client listening");

    let (out_tx, out_rx) = mpsc::channel::<TunnelFrame>(256);
    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU32::new(1));

    // Spawn S3 outbound batch flusher
    let tx_task = tokio::spawn(run_s3_tx_loop(tx_ch, out_rx));
    // Spawn S3 inbound poller
    let rx_streams = Arc::clone(&streams);
    let rx_task = tokio::spawn(run_s3_client_rx_loop(rx_ch, rx_streams));

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                let (socket, peer_addr) = accept_res?;
                let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
                info!(stream_id, peer = %peer_addr, "Accepted local TCP tunnel stream");

                let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
                streams.lock().await.insert(stream_id, in_tx);
                let _ = out_tx.send(TunnelFrame {
                    op: FRAME_OPEN,
                    stream_id,
                    payload: Vec::new(),
                }).await;

                spawn_tcp_bridge(stream_id, socket, in_rx, out_tx.clone(), Arc::clone(&streams));
            }
            _ = tokio::signal::ctrl_c() => {
                info!("Stopping tunnel-client...");
                break;
            }
        }
    }

    tx_task.abort();
    rx_task.abort();
    Ok(())
}

/// Run the remote exit endpoint (`tunnel-server`): polls S3 (`rx_ch` = `c2s`), opens TCP streams to
/// `target_addr`, and relays responses back over S3 (`tx_ch` = `s2c`).
pub async fn run_tunnel_server(
    rx_ch: Arc<ShardVeilChannel>,
    tx_ch: Arc<ShardVeilChannel>,
    target_addr: String,
) -> Result<()> {
    info!(target = %target_addr, "ShardVeil E2E TCP-over-S3 tunnel server running");

    let (out_tx, out_rx) = mpsc::channel::<TunnelFrame>(256);
    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let tx_task = tokio::spawn(run_s3_tx_loop(tx_ch, out_rx));

    // Start from current remote epoch so stale old tunnel frames are ignored cleanly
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
                info!("Stopping tunnel-server...");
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
                                warn!(epoch = env.epoch, "Malformed tunnel batch ignored");
                                continue;
                            };
                            for frame in frames {
                                match frame.op {
                                    FRAME_OPEN => {
                                        let target = target_addr.clone();
                                        let out_tx_c = out_tx.clone();
                                        let streams_c = Arc::clone(&streams);
                                        let sid = frame.stream_id;
                                        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
                                        streams.lock().await.insert(sid, in_tx);
                                        tokio::spawn(async move {
                                            match TcpStream::connect(&target).await {
                                                Ok(sock) => {
                                                    info!(stream_id = sid, target = %target, "Connected tunnel target");
                                                    spawn_tcp_bridge(sid, sock, in_rx, out_tx_c, streams_c);
                                                }
                                                Err(e) => {
                                                    warn!(stream_id = sid, error = %e, "Failed to connect tunnel target");
                                                    streams_c.lock().await.remove(&sid);
                                                    let _ = out_tx_c.send(TunnelFrame {
                                                        op: FRAME_CLOSE,
                                                        stream_id: sid,
                                                        payload: Vec::new(),
                                                    }).await;
                                                }
                                            }
                                        });
                                    }
                                    FRAME_DATA => {
                                        let sender = streams.lock().await.get(&frame.stream_id).cloned();
                                        if let Some(s) = sender {
                                            let _ = s.send(frame.payload).await;
                                        }
                                    }
                                    FRAME_CLOSE => {
                                        streams.lock().await.remove(&frame.stream_id);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "tunnel-server poll error");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }
    }

    tx_task.abort();
    Ok(())
}

async fn run_s3_client_rx_loop(
    rx_ch: Arc<ShardVeilChannel>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
) {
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
                                FRAME_DATA => {
                                    let tx = streams.lock().await.get(&frame.stream_id).cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx.send(frame.payload).await;
                                    }
                                }
                                FRAME_CLOSE => {
                                    streams.lock().await.remove(&frame.stream_id);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "tunnel-client poll error");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}

async fn run_s3_tx_loop(tx_ch: Arc<ShardVeilChannel>, mut rx: mpsc::Receiver<TunnelFrame>) {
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
            warn!(error = %e, frames = batch.len(), "S3 tunnel send failed");
        }
    }
}

fn spawn_tcp_bridge(
    stream_id: u32,
    socket: TcpStream,
    mut from_s3: mpsc::Receiver<Vec<u8>>,
    to_s3: mpsc::Sender<TunnelFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
) {
    let (mut rd, mut wr) = socket.into_split();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = to_s3
                        .send(TunnelFrame {
                            op: FRAME_CLOSE,
                            stream_id,
                            payload: Vec::new(),
                        })
                        .await;
                    streams.lock().await.remove(&stream_id);
                    break;
                }
                Ok(n) => {
                    if to_s3
                        .send(TunnelFrame {
                            op: FRAME_DATA,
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

#[allow(dead_code)]
fn _ensure_batch_helper() -> Result<()> {
    let f = vec![TunnelFrame {
        op: FRAME_DATA,
        stream_id: 1,
        payload: b"ping".to_vec(),
    }];
    let enc = encode_batch(&f);
    let dec = decode_batch(&enc)?;
    if dec.len() != 1 {
        bail!("batch roundtrip failed");
    }
    Ok(())
}

//! Encrypted multiplexed TCP port-forwarding tunnel handler (`ChannelId::Tunnel`, v1.3.0).
//! Inspired by RustDesk TCP Tunneling: forwards viewer-local `127.0.0.1:<port>` streams
//! over the existing E2EE session to `target_host:target_port` on the Host network
//! when explicitly enabled by the Host owner (`allow_tcp_tunnel == true`).

use crate::host::{send_locked, WriterGuard};
use ctd_protocol::{ChannelId, MsgType, TunnelOpenAckPayload, TunnelOpenPayload};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{timeout, Duration};

const MAX_CONCURRENT_TUNNELS: usize = 32;
const TUNNEL_READ_BUF: usize = 32 * 1024;

pub(crate) type HostTunnelTable = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;

pub(crate) fn new_tunnel_table() -> HostTunnelTable {
    Arc::new(Mutex::new(HashMap::new()))
}

pub(crate) async fn cleanup_all_tunnels(table: &HostTunnelTable) {
    table.lock().await.clear();
}

fn is_valid_tunnel_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 128
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

async fn send_open_ack(wr: &WriterGuard, tunnel_id: u32, ok: bool, error: impl Into<String>) {
    let ack = TunnelOpenAckPayload {
        tunnel_id,
        ok,
        error: error.into(),
    };
    if let Ok(bytes) = serde_json::to_vec(&ack) {
        let _ = send_locked(wr, MsgType::TunnelOpenAck, ChannelId::Tunnel, 0, &bytes).await;
    }
}

pub(crate) async fn handle_tunnel_open(
    table: &HostTunnelTable,
    wr: &WriterGuard,
    payload: &[u8],
    allowed: bool,
) {
    let Ok(req) = serde_json::from_slice::<TunnelOpenPayload>(payload) else {
        return;
    };
    if !allowed {
        send_open_ack(
            wr,
            req.tunnel_id,
            false,
            "被控端未开启 TCP 端口转发权限（或当前为只读模式）",
        )
        .await;
        return;
    }
    let host_trim = req.target_host.trim().to_string();
    if req.target_port == 0 || !is_valid_tunnel_host(&host_trim) {
        send_open_ack(wr, req.tunnel_id, false, "无效的目标主机或端口").await;
        return;
    }
    if table.lock().await.len() >= MAX_CONCURRENT_TUNNELS {
        send_open_ack(wr, req.tunnel_id, false, "并发端口转发连接数已达上限 (32)").await;
        return;
    }

    let conn_res = timeout(
        Duration::from_secs(4),
        TcpStream::connect((host_trim.as_str(), req.target_port)),
    )
    .await;
    let stream = match conn_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            send_open_ack(wr, req.tunnel_id, false, format!("远端目标连接失败: {e}")).await;
            return;
        }
        Err(_) => {
            send_open_ack(wr, req.tunnel_id, false, "远端目标连接超时 (>4s)").await;
            return;
        }
    };
    let _ = stream.set_nodelay(true);

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    table.lock().await.insert(req.tunnel_id, tx);
    send_open_ack(wr, req.tunnel_id, true, "").await;

    let (mut trd, mut twr) = stream.into_split();
    let tid = req.tunnel_id;
    let tbl_wr = table.clone();
    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if twr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = twr.shutdown().await;
        tbl_wr.lock().await.remove(&tid);
    });

    let tbl_rd = table.clone();
    let wr_rd = wr.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; TUNNEL_READ_BUF];
        loop {
            match trd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut pkt = Vec::with_capacity(4 + n);
                    pkt.extend_from_slice(&tid.to_le_bytes());
                    pkt.extend_from_slice(&buf[..n]);
                    if send_locked(&wr_rd, MsgType::TunnelData, ChannelId::Tunnel, 0, &pkt)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        tbl_rd.lock().await.remove(&tid);
        let _ = send_locked(
            &wr_rd,
            MsgType::TunnelClose,
            ChannelId::Tunnel,
            0,
            &tid.to_le_bytes(),
        )
        .await;
    });
}

pub(crate) async fn handle_tunnel_data(table: &HostTunnelTable, payload: &[u8]) {
    if payload.len() <= 4 {
        return;
    }
    let tid = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let tx_opt = table.lock().await.get(&tid).cloned();
    if let Some(tx) = tx_opt {
        if tx.send(payload[4..].to_vec()).await.is_err() {
            table.lock().await.remove(&tid);
        }
    }
}

pub(crate) async fn handle_tunnel_close(table: &HostTunnelTable, payload: &[u8]) {
    if payload.len() < 4 {
        return;
    }
    let tid = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    table.lock().await.remove(&tid);
}

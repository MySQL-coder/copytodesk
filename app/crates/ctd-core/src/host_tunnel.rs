//! Encrypted multiplexed TCP port-forwarding tunnel handler (`ChannelId::Tunnel`, v1.3.0).
//! Inspired by RustDesk TCP Tunneling: forwards viewer-local `127.0.0.1:<port>` streams
//! over the existing E2EE session to `target_host:target_port` on the Host network
//! when explicitly enabled by the Host owner (`allow_tcp_tunnel == true`).

use crate::host::{send_locked, WriterGuard};
use ctd_protocol::{ChannelId, MsgType, TunnelOpenAckPayload, TunnelOpenPayload};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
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
    let low = h.to_ascii_lowercase();
    if low == "metadata.google.internal" || low == "metadata" || low == "instance-data" {
        return false;
    }
    !h.is_empty()
        && h.len() <= 128
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

/// Blocks cloud instance metadata endpoints (AWS/GCP/Azure `169.254.169.254`, Alibaba Cloud
/// `100.100.100.200`, AWS IPv6 `fd00:ec2::254`), link-local, unspecified, broadcast, and multicast IPs.
pub(crate) fn is_blocked_tunnel_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_tunnel_ip(IpAddr::V4(mapped_v4));
            }
            let segs = v6.segments();
            let is_link_local_v6 = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified() || v6.is_multicast() || is_link_local_v6 || is_aws_imds_v6
        }
    }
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

    let resolved: Vec<SocketAddr> = match timeout(
        Duration::from_secs(3),
        lookup_host((host_trim.as_str(), req.target_port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            send_open_ack(wr, req.tunnel_id, false, format!("目标地址解析失败: {e}")).await;
            return;
        }
        Err(_) => {
            send_open_ack(wr, req.tunnel_id, false, "目标地址解析超时").await;
            return;
        }
    };
    if resolved.is_empty() || resolved.iter().any(|sa| is_blocked_tunnel_ip(sa.ip())) {
        send_open_ack(
            wr,
            req.tunnel_id,
            false,
            "安全策略已拦截云元数据或链路本地保留地址",
        )
        .await;
        return;
    }

    let conn_res = timeout(Duration::from_secs(4), TcpStream::connect(&resolved[..])).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_and_link_local_tunnel_targets() {
        assert!(is_blocked_tunnel_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_tunnel_ip("100.100.100.200".parse().unwrap()));
        assert!(is_blocked_tunnel_ip("0.0.0.0".parse().unwrap()));
        assert!(is_blocked_tunnel_ip("fe80::1".parse().unwrap()));
        assert!(is_blocked_tunnel_ip("fd00:ec2::254".parse().unwrap()));
        assert!(is_blocked_tunnel_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!is_valid_tunnel_host("metadata.google.internal"));

        assert!(!is_blocked_tunnel_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_blocked_tunnel_ip("::1".parse().unwrap()));
        assert!(!is_blocked_tunnel_ip("192.168.1.50".parse().unwrap()));
        assert!(is_valid_tunnel_host("127.0.0.1"));
    }
}

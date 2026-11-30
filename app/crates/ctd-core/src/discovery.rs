//! Zero-configuration LAN UDP peer discovery (`19802/udp`, v0.9.0 P6):
//! - Host runs a lightweight UDP responder answering `"CTD1_DISCOVER_V1"` probes
//! - Client broadcasts to `255.255.255.255`, local `/24` directed broadcast, and `127.0.0.1` to discover nearby peers in ~300ms.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub const DISCOVERY_UDP_PORT: u16 = 19802;
const PROBE_MAGIC: &[u8] = b"CTD1_DISCOVER_V1";
const REPLY_MAGIC: &str = "CTD1_HERE_V1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BeaconWire {
    magic: String,
    device_id: String,
    device_name: String,
    os: String,
    port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDiscoveredPeer {
    pub addr: String,
    pub ip: String,
    pub port: u16,
    pub device_id: String,
    pub device_name: String,
    pub os: String,
}

pub fn spawn_lan_responder(
    bind_port: u16,
    discovery_port: u16,
    device_id: String,
    device_name: String,
    stop_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let bind_addr = format!("0.0.0.0:{discovery_port}");
        let Ok(sock) = tokio::net::UdpSocket::bind(&bind_addr).await else {
            return;
        };
        let reply_json = serde_json::to_vec(&BeaconWire {
            magic: REPLY_MAGIC.to_string(),
            device_id,
            device_name,
            os: std::env::consts::OS.to_string(),
            port: bind_port,
        })
        .unwrap_or_default();

        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                _ = stop_notify.notified() => break,
                res = sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        if n >= PROBE_MAGIC.len() && &buf[..PROBE_MAGIC.len()] == PROBE_MAGIC {
                            let _ = sock.send_to(&reply_json, peer).await;
                        }
                    }
                }
            }
        }
    });
}

fn local_subnet_broadcast(port: u16) -> Option<SocketAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    if let SocketAddr::V4(v4) = sock.local_addr().ok()? {
        let oct = v4.ip().octets();
        if oct[0] != 127 && oct[0] != 0 {
            return Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(oct[0], oct[1], oct[2], 255),
                port,
            )));
        }
    }
    None
}

pub fn scan_lan_peers(discovery_port: u16, timeout_ms: u64) -> Vec<LanDiscoveredPeer> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(45)));

    let mut targets = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, discovery_port)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, discovery_port)),
    ];
    if let Some(sub_bcast) = local_subnet_broadcast(discovery_port) {
        if !targets.contains(&sub_bcast) {
            targets.push(sub_bcast);
        }
    }

    for t in &targets {
        let _ = sock.send_to(PROBE_MAGIC, t);
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(80, 1500));
    let mut found: HashMap<String, LanDiscoveredPeer> = HashMap::new();
    let mut buf = [0u8; 1024];

    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Ok(wire) = serde_json::from_slice::<BeaconWire>(&buf[..n]) {
                    if wire.magic == REPLY_MAGIC && wire.port > 0 {
                        let ip = src.ip().to_string();
                        let addr = format!("{ip}:{}", wire.port);
                        found.insert(
                            addr.clone(),
                            LanDiscoveredPeer {
                                addr,
                                ip,
                                port: wire.port,
                                device_id: wire.device_id,
                                device_name: wire.device_name,
                                os: wire.os,
                            },
                        );
                    }
                }
            }
            Err(_) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
    }

    let mut list: Vec<LanDiscoveredPeer> = found.into_values().collect();
    list.sort_by(|a, b| a.addr.cmp(&b.addr));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_lan_discovery_loopback_roundtrip() {
        let probe_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let stop = Arc::new(Notify::new());
        spawn_lan_responder(
            19800,
            free_port,
            "888111222".into(),
            "UnitTestHost".into(),
            stop.clone(),
        );
        tokio::time::sleep(Duration::from_millis(25)).await;

        let peers = tokio::task::spawn_blocking(move || scan_lan_peers(free_port, 180))
            .await
            .unwrap();
        stop.notify_waiters();

        assert!(peers.iter().any(|p| p.device_id == "888111222" && p.port == 19800));
    }
}

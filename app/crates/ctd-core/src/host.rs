//! Cross-platform async Host service (v0.5.0 P2):
//! - Dual-password E2EE (`token` temporary + optional `unattended_token` permanent password)
//! - Multi-monitor enumeration & live hot-switching (`MonitorSelect` / `MonitorSelectAck`)
//! - Real-time delta-only `CursorState` push (`ChannelId::Cursor`)
//! - Active session audit list + instant `kick_viewers()` owner override
//! - Anti-hijack Relay ownership proof + sliding-window brute-force limiter + chunked file transfer

use crate::audio::{is_audio_loopback_supported, spawn_audio_loopback};
use crate::capture::{create_capturer, now_us};
use crate::host_auth::{compute_ownership_proof, validate_token, verify_host_token_role};
use crate::host_files::{
    cleanup_active_uploads, cleanup_temp_zips, encode_download_chunk_err, handle_file_action,
    handle_file_download, handle_file_download_chunk, handle_file_list, handle_file_upload,
    handle_file_upload_chunk, ActiveDownload, ActiveUploads, TempZips,
};
use crate::host_tunnel::{
    cleanup_all_tunnels, handle_tunnel_close, handle_tunnel_data, handle_tunnel_open,
    new_tunnel_table,
};
pub use crate::host_auth::{AuthRateLimiter, MIN_TOKEN_LEN};
use crate::clipboard;
use crate::codec::{downsample_rgba_crisp, encode_full_screenshot, CompoundTileEncoder};
use crate::cursor;
use crate::discovery::{spawn_lan_responder, DISCOVERY_UDP_PORT};
use crate::input::{create_injector, InputInjector};
use crate::power::{set_thread_prevent_sleep, SleepInhibitor};
use ctd_protocol::{
    frame_flags, hmac_sha256, read_frame, read_frame_opt_cipher, read_line_unbuffered, write_frame,
    write_frame_opt_cipher, ChannelId, ChatMessagePayload, CursorStatePacket, HelloAckPayload,
    HelloPayload, KeyEventPacket, MonitorInfo, MonitorSelectAckPayload, MouseEventPacket, MsgType,
    PrivacyAckPayload, SendCipher, ServerE2eeHandshake,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{broadcast, Mutex, Notify, RwLock, Semaphore};
use tokio::time::{sleep, Duration, Instant};

fn default_true() -> bool {
    true
}

pub fn default_shared_files_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                let d = PathBuf::from(profile)
                    .join("Downloads")
                    .join("CopyToDesk-Shared");
                if std::fs::create_dir_all(&d).is_ok() {
                    return d;
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let d = PathBuf::from(&home)
                    .join("Downloads")
                    .join("CopyToDesk-Shared");
                if std::fs::create_dir_all(&d).is_ok() {
                    return d;
                }
                let fallback_home = PathBuf::from(home).join("CopyToDesk-Shared");
                if std::fs::create_dir_all(&fallback_home).is_ok() {
                    return fallback_home;
                }
            }
        }
    }
    let tmp = std::env::temp_dir().join("CopyToDesk").join("shared-files");
    let _ = std::fs::create_dir_all(&tmp);
    tmp
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostConfig {
    pub bind_addr: String,
    pub token: String,
    #[serde(default)]
    pub unattended_token: String,
    #[serde(default)]
    pub view_only_token: String,
    pub device_id: String,
    #[serde(default)]
    pub device_secret: String,
    pub device_name: String,
    pub relay_addr: Option<String>,
    pub fps: u32,
    pub jpeg_quality: u8,
    pub force_synthetic: bool,
    pub file_root: PathBuf,
    #[serde(default)]
    pub allow_input: bool,
    pub allow_exec: bool,
    pub exec_allowlist: Vec<String>,
    #[serde(default = "default_true")]
    pub prevent_sleep: bool,
    #[serde(default = "default_true")]
    pub auto_clipboard_sync: bool,
    #[serde(default = "default_true")]
    pub allow_audio: bool,
    #[serde(default = "default_true")]
    pub allow_privacy_mode: bool,
    #[serde(default = "default_true")]
    pub lan_discovery: bool,
    #[serde(default = "default_true")]
    pub require_e2ee: bool,
    #[serde(default)]
    pub require_consent_for_temp: bool,
    #[serde(default)]
    pub allow_tcp_tunnel: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:19800".to_string(),
            // No shared defaults: callers must supply a unique device id and a strong token.
            token: String::new(),
            unattended_token: String::new(),
            view_only_token: String::new(),
            device_id: String::new(),
            device_secret: String::new(),
            device_name: std::env::consts::OS.to_string(),
            relay_addr: Some("38.34.13.214:19901".to_string()),
            fps: 30,
            jpeg_quality: 72,
            force_synthetic: false,
            file_root: PathBuf::new(),
            allow_input: true,
            allow_exec: false,
            exec_allowlist: vec!["echo".into(), "hostname".into(), "whoami".into()],
            prevent_sleep: true,
            auto_clipboard_sync: true,
            allow_audio: true,
            allow_privacy_mode: true,
            lan_discovery: true,
            require_e2ee: true,
            require_consent_for_temp: false,
            allow_tcp_tunnel: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRequest {
    pub req_id: String,
    pub client_name: String,
    pub source: String,
    pub requested_view_only: bool,
    pub timeout_sec: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConsentDecision {
    AllowFull,
    AllowViewOnly,
    Reject,
}

pub type PrivacyCallback = Arc<dyn Fn(bool) -> Result<bool, String> + Send + Sync>;
pub type ChatCallback = Arc<dyn Fn(ChatMessagePayload) + Send + Sync>;
pub type ConsentCallback = Arc<dyn Fn(ConsentRequest) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub running: bool,
    pub device_id: String,
    pub bind_addr: String,
    pub lan_addrs: Vec<String>,
    pub relay_addr: Option<String>,
    pub relay_status: String,
    pub capture_backend: String,
    pub width: u32,
    pub height: u32,
    pub monitors: Vec<MonitorInfo>,
    pub active_monitor: u16,
    pub active_sessions: Vec<String>,
    pub exec_enabled: bool,
    pub file_root: String,
    pub prevent_sleep: bool,
    pub privacy_active: bool,
    pub audio_supported: bool,
}

struct SharedState {
    cfg: HostConfig,
    lan_addrs: Vec<String>,
    relay_status: std::sync::RwLock<String>,
    auth_limiter: AuthRateLimiter,
    auth_kdf_sem: Arc<Semaphore>,
    width: AtomicU32,
    height: AtomicU32,
    monitors: std::sync::RwLock<Vec<MonitorInfo>>,
    active_monitor: AtomicU16,
    requested_monitor: AtomicI32,
    active_sessions: std::sync::RwLock<HashMap<String, String>>,
    capture_backend: String,
    latest_rgba: RwLock<Vec<u8>>,
    clipboard: RwLock<String>,
    clipboard_png: RwLock<Vec<u8>>,
    last_clip_hash: std::sync::Mutex<(bool, [u8; 32])>,
    sleep_guard: std::sync::Mutex<Option<SleepInhibitor>>,
    injector: Arc<dyn InputInjector>,
    frame_tx: broadcast::Sender<(u8, Vec<u8>)>,
    cursor_tx: broadcast::Sender<[u8; 6]>,
    clipboard_tx: broadcast::Sender<Vec<u8>>,
    chat_tx: broadcast::Sender<Vec<u8>>,
    audio_tx: broadcast::Sender<Vec<u8>>,
    audio_listeners: Arc<AtomicUsize>,
    audio_supported: bool,
    privacy_active: AtomicBool,
    privacy_cb: std::sync::RwLock<Option<PrivacyCallback>>,
    chat_cb: std::sync::RwLock<Option<ChatCallback>>,
    consent_cb: std::sync::RwLock<Option<ConsentCallback>>,
    pending_consents: std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<ConsentDecision>>>,
    force_keyframe: AtomicBool,
    last_lag_kf_ms: AtomicU64,
    has_captured_frame: AtomicBool,
    snapshot_req: AtomicBool,
    snapshot_ready: Notify,
    session_stream_prefs: std::sync::Mutex<HashMap<String, (u32, u8, u8)>>,
    stream_max_w: AtomicU32,
    stream_quality: AtomicU8,
    stream_fps: AtomicU8,
    running: Arc<AtomicBool>,
    cap_thread: std::sync::OnceLock<std::thread::Thread>,
    audio_thread: std::sync::OnceLock<std::thread::Thread>,
    stop_notify: Arc<Notify>,
    kick_notify: Notify,
}

impl SharedState {
    fn wake_capturer(&self) {
        if let Some(t) = self.cap_thread.get() {
            t.unpark();
        }
    }

    fn wake_audio(&self) {
        if let Some(t) = self.audio_thread.get() {
            t.unpark();
        }
    }
}

fn apply_privacy_state(state: &SharedState, want: bool) -> Result<bool, String> {
    let cb_opt = state.privacy_cb.read().ok().and_then(|g| g.clone());
    if let Some(cb) = cb_opt {
        let applied = cb(want)?;
        state.privacy_active.store(applied, Ordering::Release);
        Ok(applied)
    } else if !want {
        state.privacy_active.store(false, Ordering::Release);
        Ok(false)
    } else {
        Err("当前环境不支持物理隐私屏遮罩".into())
    }
}

pub struct HostHandle {
    state: Arc<SharedState>,
}

fn discover_lan_endpoints(bind_addr: &str) -> Vec<String> {
    let port = bind_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(19800);
    if bind_addr.starts_with("127.") {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                let ip = local.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    out.push(format!("{ip}:{port}"));
                }
            }
        }
    }
    out
}

impl HostHandle {
    pub async fn start(mut cfg: HostConfig) -> Result<Self, String> {
        validate_token("临时访问密码", &cfg.token, true)?;
        validate_token("无人值守密码", &cfg.unattended_token, false)?;
        validate_token("只读演示密码", &cfg.view_only_token, false)?;
        cfg.device_id = cfg.device_id.trim().to_string();
        let uses_relay = cfg
            .relay_addr
            .as_deref()
            .map(|r| !r.trim().is_empty())
            .unwrap_or(false);
        if uses_relay && cfg.device_id.is_empty() {
            return Err("使用中继时必须设置本机设备代码".into());
        }
        if cfg.file_root.as_os_str().is_empty() || cfg.file_root.is_relative() {
            cfg.file_root = default_shared_files_dir();
        }
        std::fs::create_dir_all(&cfg.file_root)
            .map_err(|e| format!("create file_root {:?}: {}", cfg.file_root, e))?;
        if let Ok(rd) = std::fs::read_dir(&cfg.file_root) {
            for item in rd.flatten() {
                let fname = item.file_name();
                let name_str = fname.to_string_lossy();
                if name_str.starts_with(".ctdtemp_") || name_str.ends_with(".ctdpart") {
                    let _ = std::fs::remove_file(item.path());
                }
            }
        }

        let listener = TcpListener::bind(&cfg.bind_addr)
            .await
            .map_err(|e| format!("bind {}: {}", cfg.bind_addr, e))?;
        if cfg.bind_addr.ends_with(":0") {
            if let Ok(actual) = listener.local_addr() {
                cfg.bind_addr = actual.to_string();
            }
        }

        let lan_addrs = discover_lan_endpoints(&cfg.bind_addr);
        let mut capturer = create_capturer(cfg.force_synthetic);
        let (init_w, init_h) = capturer.dimensions();
        let init_monitors = capturer.monitors();
        let init_active_mon = capturer.active_monitor();
        let init_mon_info = capturer.active_monitor_info();
        let capture_backend = capturer.backend_name().to_string();

        let injector = create_injector(cfg.allow_input);
        injector.set_target_monitor(&init_mon_info);

        let (frame_tx, _) = broadcast::channel(3);
        let (cursor_tx, _) = broadcast::channel(16);
        let (clipboard_tx, _) = broadcast::channel(8);
        let (chat_tx, _) = broadcast::channel(16);
        let (audio_tx, _) = broadcast::channel(16);
        let audio_listeners = Arc::new(AtomicUsize::new(0));
        let audio_supported = is_audio_loopback_supported(cfg.force_synthetic);
        let running = Arc::new(AtomicBool::new(true));
        let stop_notify = Arc::new(Notify::new());
        let sleep_inhibitor = SleepInhibitor::acquire(cfg.prevent_sleep && !cfg.force_synthetic);

        let initial_relay_status = if cfg.relay_addr.as_deref().unwrap_or("").is_empty() {
            "disabled".to_string()
        } else {
            "connecting".to_string()
        };

        let state = Arc::new(SharedState {
            stream_max_w: AtomicU32::new(1280),
            stream_quality: AtomicU8::new(cfg.jpeg_quality.clamp(30, 92)),
            stream_fps: AtomicU8::new(cfg.fps.clamp(5, 60) as u8),
            cfg: cfg.clone(),
            lan_addrs,
            relay_status: std::sync::RwLock::new(initial_relay_status),
            auth_limiter: AuthRateLimiter::new(),
            auth_kdf_sem: Arc::new(Semaphore::new(4)),
            width: AtomicU32::new(init_w),
            height: AtomicU32::new(init_h),
            monitors: std::sync::RwLock::new(init_monitors),
            active_monitor: AtomicU16::new(init_active_mon),
            requested_monitor: AtomicI32::new(-1),
            active_sessions: std::sync::RwLock::new(HashMap::new()),
            capture_backend,
            latest_rgba: RwLock::new(vec![0u8; (init_w * init_h * 4) as usize]),
            clipboard: RwLock::new(String::new()),
            clipboard_png: RwLock::new(Vec::new()),
            last_clip_hash: std::sync::Mutex::new((false, [0u8; 32])),
            sleep_guard: std::sync::Mutex::new(Some(sleep_inhibitor)),
            injector,
            frame_tx,
            cursor_tx,
            clipboard_tx,
            chat_tx,
            audio_tx: audio_tx.clone(),
            audio_listeners: audio_listeners.clone(),
            audio_supported,
            privacy_active: AtomicBool::new(false),
            privacy_cb: std::sync::RwLock::new(None),
            chat_cb: std::sync::RwLock::new(None),
            consent_cb: std::sync::RwLock::new(None),
            pending_consents: std::sync::Mutex::new(HashMap::new()),
            force_keyframe: AtomicBool::new(true),
            last_lag_kf_ms: AtomicU64::new(0),
            has_captured_frame: AtomicBool::new(false),
            snapshot_req: AtomicBool::new(false),
            snapshot_ready: Notify::new(),
            session_stream_prefs: std::sync::Mutex::new(HashMap::new()),
            running: running.clone(),
            cap_thread: std::sync::OnceLock::new(),
            audio_thread: std::sync::OnceLock::new(),
            stop_notify: stop_notify.clone(),
            kick_notify: Notify::new(),
        });

        if cfg.allow_audio && audio_supported {
            let aud_th = spawn_audio_loopback(
                running,
                audio_listeners,
                audio_tx,
                cfg.force_synthetic,
            );
            let _ = state.audio_thread.set(aud_th);
        }

        if cfg.lan_discovery && !cfg.force_synthetic && !cfg.bind_addr.starts_with("127.") {
            let port = cfg
                .bind_addr
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(19800);
            spawn_lan_responder(
                port,
                DISCOVERY_UDP_PORT,
                cfg.device_id.clone(),
                cfg.device_name.clone(),
                stop_notify,
            );
        }

        // 1. Capture + Multi-Monitor Switch + Cursor Delta + Incremental Tile Encode loop
        let cap_state = state.clone();
        let cap_join = std::thread::spawn(move || {
            let keep_awake = cap_state.cfg.prevent_sleep && !cap_state.cfg.force_synthetic;
            if keep_awake {
                set_thread_prevent_sleep(true);
            }
            let mut cur_w = init_w;
            let mut cur_h = init_h;
            let mut cur_sw = 0u32;
            let mut cur_sh = 0u32;
            let mut cur_q = 0u8;
            let mut encoder = CompoundTileEncoder::new(cur_w, cur_h, 128, 72, 3);
            let mut raw_buf = vec![0u8; (cur_w * cur_h * 4) as usize];
            let mut scaled_buf: Vec<u8> = Vec::new();
            let mut last_cursor: Option<CursorStatePacket> = None;
            let mut was_active = false;

            while cap_state.running.load(Ordering::Relaxed) {
                let t0 = std::time::Instant::now();

                // Check for pending monitor hot-switch request
                let req_mon = cap_state.requested_monitor.swap(-1, Ordering::AcqRel);
                if req_mon >= 0 {
                    if let Some(mon_info) = capturer.select_monitor(req_mon as u16) {
                        let (nw, nh) = capturer.dimensions();
                        cur_w = nw;
                        cur_h = nh;
                        raw_buf.resize((cur_w * cur_h * 4) as usize, 0);
                        cap_state.width.store(cur_w, Ordering::Release);
                        cap_state.height.store(cur_h, Ordering::Release);
                        cap_state
                            .active_monitor
                            .store(mon_info.index, Ordering::Release);
                        cap_state.injector.set_target_monitor(&mon_info);
                        if let Ok(mut mg) = cap_state.monitors.write() {
                            *mg = capturer.monitors();
                        }
                        cur_sw = 0; // trigger encoder reset + keyframe
                        last_cursor = None;
                        cap_state.force_keyframe.store(true, Ordering::Release);
                    }
                }

                let want_snap = cap_state.snapshot_req.load(Ordering::Acquire);
                let has_subscribers = cap_state.frame_tx.receiver_count() > 0 || want_snap;

                // v1.0.2 P1: True on-demand idle sleep — zero OS screen capture or RGBA copies when 0 viewers are connected.
                // Any connecting viewer, monitor switch, screenshot RPC, or stop() calls wake_capturer() (Thread::unpark) for <1ms wakeup.
                if !has_subscribers {
                    if was_active {
                        was_active = false;
                        last_cursor = None;
                        cap_state.force_keyframe.store(true, Ordering::Release);
                    }
                    if cap_state.running.load(Ordering::Relaxed) {
                        std::thread::park_timeout(Duration::from_secs(2));
                    }
                    continue;
                }
                was_active = true;

                // Sample native OS cursor position & shape (only broadcast 6-byte delta when changed)
                let active_mon_info = capturer.active_monitor_info();
                if let Some(cur_pkt) = cursor::sample_cursor(&active_mon_info) {
                    if last_cursor != Some(cur_pkt) {
                        last_cursor = Some(cur_pkt);
                        let _ = cap_state.cursor_tx.send(cur_pkt.serialize());
                    }
                }

                if capturer.capture_rgba(&mut raw_buf) {
                    // v1.5.0 P1: Zero-copy hot capture loop — only copy full RGBA into `latest_rgba`
                    // on the initial frame or when an explicit `ScreenshotReq` sets `snapshot_req`.
                    let need_store = cap_state.snapshot_req.swap(false, Ordering::AcqRel)
                        || !cap_state.has_captured_frame.load(Ordering::Relaxed);
                    if need_store {
                        if let Ok(mut guard) = cap_state.latest_rgba.try_write() {
                            if guard.len() != raw_buf.len() {
                                *guard = raw_buf.clone();
                            } else {
                                guard.clone_from(&raw_buf);
                            }
                            cap_state.has_captured_frame.store(true, Ordering::Release);
                            cap_state.snapshot_ready.notify_waiters();
                        }
                    }
                    let max_w = cap_state.stream_max_w.load(Ordering::Relaxed);
                    let q = cap_state.stream_quality.load(Ordering::Relaxed);
                    let (sw, sh) = if max_w > 0 && cur_w > max_w {
                        let nh = ((cur_h as u64 * max_w as u64) / cur_w as u64).max(1) as u32;
                        (max_w, nh)
                    } else {
                        (cur_w, cur_h)
                    };

                    let mut force_kf = cap_state.force_keyframe.swap(false, Ordering::AcqRel);
                    if sw != cur_sw || sh != cur_sh || q != cur_q {
                        cur_sw = sw;
                        cur_sh = sh;
                        cur_q = q;
                        encoder = CompoundTileEncoder::new(sw, sh, 128, q, 3);
                        force_kf = true;
                    }

                    let encode_slice: &[u8] = if sw == cur_w && sh == cur_h {
                        &raw_buf
                    } else {
                        downsample_rgba_crisp(&raw_buf, cur_w, cur_h, sw, sh, &mut scaled_buf);
                        &scaled_buf
                    };

                    if encode_slice.len() == (sw * sh * 4) as usize {
                        let (pkt, flags) =
                            encoder.encode_rgba(encode_slice, now_us(), force_kf);
                        if !pkt.tiles.is_empty() {
                            let _ = cap_state.frame_tx.send((flags, pkt.serialize()));
                        }
                    }
                }

                let dyn_fps = cap_state.stream_fps.load(Ordering::Relaxed).clamp(5, 60) as u64;
                let interval = Duration::from_millis((1000 / dyn_fps).max(15));
                let elapsed = t0.elapsed();
                if elapsed < interval && cap_state.running.load(Ordering::Relaxed) {
                    std::thread::park_timeout(interval - elapsed);
                }
            }
            if keep_awake {
                set_thread_prevent_sleep(false);
            }
        });
        let _ = state.cap_thread.set(cap_join.thread().clone());

        // 1b. Passive OS Clipboard Delta Watcher (only polls while >=1 viewer is connected)
        if cfg.auto_clipboard_sync && !cfg.force_synthetic {
            let clip_state = state.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(900));
                loop {
                    tokio::select! {
                        _ = clip_state.stop_notify.notified() => break,
                        _ = iv.tick() => {
                            if !clip_state.running.load(Ordering::Relaxed) {
                                break;
                            }
                            let has_viewers = clip_state.clipboard_tx.receiver_count() > 0;
                            if !has_viewers {
                                if let Ok(mut g) = clip_state.last_clip_hash.lock() {
                                    g.0 = false;
                                }
                                continue;
                            }
                            let Ok(txt) = tokio::task::spawn_blocking(clipboard::get_text).await else {
                                continue;
                            };
                            if txt.is_empty() || txt.len() > 256 * 1024 {
                                continue;
                            }
                            let digest: [u8; 32] = Sha256::digest(txt.as_bytes()).into();
                            let should_push = if let Ok(mut g) = clip_state.last_clip_hash.lock() {
                                if !g.0 {
                                    // Seed baseline on new viewer session without clobbering viewer's local clipboard
                                    *g = (true, digest);
                                    false
                                } else if g.1 != digest {
                                    g.1 = digest;
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if should_push {
                                *clip_state.clipboard.write().await = txt.clone();
                                let _ = clip_state.clipboard_tx.send(txt.into_bytes());
                            }
                        }
                    }
                }
            });
        }

        // 2. Direct TCP accept loop
        let srv_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = srv_state.stop_notify.notified() => break,
                    res = listener.accept() => {
                        if let Ok((stream, peer)) = res {
                            let _ = stream.set_nodelay(true);
                            let st = srv_state.clone();
                            let source = format!("direct:{}", peer.ip());
                            tokio::spawn(async move { handle_client(st, stream, source).await; });
                        }
                    }
                }
            }
        });

        // 3. Optional outbound Relay registration + ownership binding + 20s PING/PONG keepalive
        if let Some(relay_addr) = cfg.relay_addr.clone() {
            if !relay_addr.is_empty() {
                let r_state = state.clone();
                tokio::spawn(async move {
                    relay_loop(r_state, relay_addr).await;
                });
            }
        }

        Ok(Self { state })
    }

    pub fn status(&self) -> HostStatus {
        let relay_status = self
            .state
            .relay_status
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let monitors = self
            .state
            .monitors
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let active_sessions = self
            .state
            .active_sessions
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        HostStatus {
            running: self.state.running.load(Ordering::Relaxed),
            device_id: self.state.cfg.device_id.clone(),
            bind_addr: self.state.cfg.bind_addr.clone(),
            lan_addrs: self.state.lan_addrs.clone(),
            relay_addr: self.state.cfg.relay_addr.clone(),
            relay_status,
            capture_backend: self.state.capture_backend.clone(),
            width: self.state.width.load(Ordering::Relaxed),
            height: self.state.height.load(Ordering::Relaxed),
            monitors,
            active_monitor: self.state.active_monitor.load(Ordering::Relaxed),
            active_sessions,
            exec_enabled: self.state.cfg.allow_exec,
            file_root: self.state.cfg.file_root.to_string_lossy().to_string(),
            prevent_sleep: self.state.cfg.prevent_sleep,
            privacy_active: self.state.privacy_active.load(Ordering::Relaxed),
            audio_supported: self.state.audio_supported && self.state.cfg.allow_audio,
        }
    }

    pub fn set_privacy_handler(&self, cb: PrivacyCallback) {
        if let Ok(mut g) = self.state.privacy_cb.write() {
            *g = Some(cb);
        }
    }

    pub fn set_chat_handler(&self, cb: ChatCallback) {
        if let Ok(mut g) = self.state.chat_cb.write() {
            *g = Some(cb);
        }
    }

    pub fn set_consent_handler(&self, cb: ConsentCallback) {
        if let Ok(mut g) = self.state.consent_cb.write() {
            *g = Some(cb);
        }
    }

    pub fn resolve_consent(&self, req_id: &str, decision: ConsentDecision) -> bool {
        if let Ok(mut g) = self.state.pending_consents.lock() {
            if let Some(tx) = g.remove(req_id) {
                return tx.send(decision).is_ok();
            }
        }
        false
    }

    pub fn send_chat(&self, sender: &str, text: &str) {
        let clean = text.trim();
        if clean.is_empty() {
            return;
        }
        let msg = ChatMessagePayload {
            sender: sender.to_string(),
            text: clean.chars().take(2000).collect(),
            ts_ms: now_us() / 1000,
        };
        if let Ok(bytes) = serde_json::to_vec(&msg) {
            let _ = self.state.chat_tx.send(bytes);
        }
    }

    pub fn set_privacy_mode(&self, enabled: bool) -> Result<bool, String> {
        apply_privacy_state(&self.state, enabled)
    }

    pub fn push_clipboard_text(&self, text: &str) {
        if !text.is_empty() {
            let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
            if let Ok(mut g) = self.state.last_clip_hash.lock() {
                *g = (true, digest);
            }
            let _ = self.state.clipboard_tx.send(text.as_bytes().to_vec());
        }
    }

    pub fn kick_viewers(&self) {
        let _ = apply_privacy_state(&self.state, false);
        self.state.kick_notify.notify_waiters();
    }

    pub fn stop(&self) {
        self.state.running.store(false, Ordering::Release);
        let _ = apply_privacy_state(&self.state, false);
        if let Ok(mut g) = self.state.sleep_guard.lock() {
            let _ = g.take();
        }
        self.state.wake_capturer();
        self.state.wake_audio();
        self.state.kick_notify.notify_waiters();
        self.state.stop_notify.notify_waiters();
    }
}

fn set_relay_status(state: &SharedState, s: impl Into<String>) {
    if let Ok(mut g) = state.relay_status.write() {
        *g = s.into();
    }
}

async fn relay_loop(state: Arc<SharedState>, relay_addr: String) {
    let ownership_key_hex = compute_ownership_proof(&state.cfg.device_id, &state.cfg.device_secret);
    let ownership_key_bytes = ownership_key_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok());
    let key_part = ownership_key_hex
        .as_deref()
        .map(|k| format!(" KEY={k}"))
        .unwrap_or_default();
    let mut use_register2 = ownership_key_bytes.is_some();

    while state.running.load(Ordering::Relaxed) {
        let connect_fut = TcpStream::connect(&relay_addr);
        let stream = tokio::select! {
            _ = state.stop_notify.notified() => break,
            res = tokio::time::timeout(Duration::from_secs(6), connect_fut) => {
                match res {
                    Ok(Ok(s)) => s,
                    _ => {
                        set_relay_status(&state, "reconnecting");
                        tokio::select! {
                            _ = state.stop_notify.notified() => break,
                            _ = sleep(Duration::from_secs(2)) => continue,
                        }
                    }
                }
            }
        };

        let _ = stream.set_nodelay(true);
        let mut reader = BufReader::new(stream);
        let lan_part = if state.lan_addrs.is_empty() {
            String::new()
        } else {
            format!(" LAN={}", state.lan_addrs.join(","))
        };
        let reg = if use_register2 {
            format!(
                "REGISTER2 {} {}{}\n",
                state.cfg.device_id, state.cfg.device_name, lan_part
            )
        } else {
            format!(
                "REGISTER {} {}{}{}\n",
                state.cfg.device_id, state.cfg.device_name, lan_part, key_part
            )
        };

        let mut backoff_secs = 2u64;
        if reader.get_mut().write_all(reg.as_bytes()).await.is_ok() {
            let mut line = String::new();
            let mut got_line = tokio::time::timeout(Duration::from_secs(6), reader.read_line(&mut line))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_some();

            // v1.1.0 Challenge-Response device ownership proof (zero static key replay on reconnect)
            if got_line && line.trim().starts_with("CHALLENGE ") {
                let parts: Vec<&str> = line.trim().split_whitespace().collect();
                let nonce = parts.get(1).copied().unwrap_or("");
                let mode = parts.get(2).copied().unwrap_or("OWNED");
                if let (Some(key_bytes), Some(key_hex)) =
                    (ownership_key_bytes.as_deref(), ownership_key_hex.as_deref())
                {
                    let msg = format!("CTD-OWN-v2:{}:{nonce}", state.cfg.device_id);
                    let mac_hex = hex::encode(hmac_sha256(key_bytes, msg.as_bytes()));
                    let reply = match mode {
                        "NEW" => format!("BIND {key_hex} {mac_hex}\n"),
                        "MIGRATE" => format!("MIGRATE {key_hex} {key_hex} {mac_hex}\n"),
                        _ => format!("AUTH {mac_hex}\n"),
                    };
                    if reader.get_mut().write_all(reply.as_bytes()).await.is_ok() {
                        line.clear();
                        got_line = tokio::time::timeout(
                            Duration::from_secs(6),
                            reader.read_line(&mut line),
                        )
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_some();
                    } else {
                        got_line = false;
                    }
                } else {
                    got_line = false;
                }
            } else if got_line
                && use_register2
                && line.trim().starts_with("ERR UNKNOWN_CMD")
            {
                // Older pre-v1.1.0 relay: gracefully downgrade to legacy REGISTER on next reconnect
                use_register2 = false;
                backoff_secs = 1;
                got_line = false;
            }

            if got_line {
                let trimmed_resp = line.trim();
                if trimmed_resp.starts_with("OK REGISTERED") {
                    set_relay_status(&state, "connected");
                    let mut hb_interval = tokio::time::interval(Duration::from_secs(20));
                    hb_interval.tick().await;
                    let mut last_pong = Instant::now();

                    while state.running.load(Ordering::Relaxed) {
                        line.clear();
                        tokio::select! {
                            _ = state.stop_notify.notified() => return,
                            _ = hb_interval.tick() => {
                                if last_pong.elapsed() > Duration::from_secs(45) {
                                    break;
                                }
                                if reader.get_mut().write_all(b"PING\n").await.is_err() {
                                    break;
                                }
                            }
                            res = reader.read_line(&mut line) => {
                                match res {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        last_pong = Instant::now();
                                        let trimmed = line.trim();
                                        if let Some(sid) = trimmed.strip_prefix("INCOMING ") {
                                            let session_id = sid.trim().to_string();
                                            let st = state.clone();
                                            let addr = relay_addr.clone();
                                            tokio::spawn(async move {
                                                if let Ok(Ok(mut ds)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)).await {
                                                    let _ = ds.set_nodelay(true);
                                                    let acc = format!("ACCEPT {session_id}\n");
                                                    if ds.write_all(acc.as_bytes()).await.is_ok() {
                                                        if let Ok(Ok(ok)) = tokio::time::timeout(
                                                            Duration::from_secs(5),
                                                            read_line_unbuffered(&mut ds, 256),
                                                        )
                                                        .await
                                                        {
                                                            if ok.starts_with("OK TUNNEL") {
                                                                // v1.0.1+ relays append the viewer's public IP so brute-force
                                                                // limiting stays per-attacker even through the relay.
                                                                let peer_ip = ok
                                                                    .trim()
                                                                    .strip_prefix("OK TUNNEL")
                                                                    .map(str::trim)
                                                                    .filter(|s| !s.is_empty() && s.len() <= 64)
                                                                    .unwrap_or("unknown");
                                                                let source = format!("relay:{peer_ip}");
                                                                handle_client(st, ds, source).await;
                                                            }
                                                        }
                                                    }
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    set_relay_status(&state, "reconnecting");
                } else if trimmed_resp.contains("ALREADY_OWNED") {
                    set_relay_status(&state, "already_owned");
                    backoff_secs = 15;
                } else {
                    set_relay_status(&state, format!("error:{trimmed_resp}"));
                }
            }
        }

        tokio::select! {
            _ = state.stop_notify.notified() => break,
            _ = sleep(Duration::from_secs(backoff_secs)) => {}
        }
    }
}

pub(crate) type WriterGuard =
    Arc<Mutex<(tokio::net::tcp::OwnedWriteHalf, u32, Option<SendCipher>)>>;

async fn handle_client(state: Arc<SharedState>, stream: TcpStream, source: String) {
    if state.auth_limiter.is_locked_out(&source) {
        tracing::warn!(source = %source, "Rejected connection from rate-limited source");
        return;
    }

    let (mut rd, mut wr_raw) = stream.into_split();

    let Ok(Ok((first_hdr, first_payload))) =
        tokio::time::timeout(Duration::from_secs(6), read_frame(&mut rd)).await
    else {
        return;
    };

    let (mut rx_cipher, tx_cipher, hello, token_view_only, used_temp_token) = match first_hdr.msg_type {
        MsgType::E2eeInit => {
            let use_v2_kdf = (first_hdr.flags & frame_flags::E2EE_V2_KDF) != 0;
            if state.cfg.require_e2ee && !use_v2_kdf {
                state.auth_limiter.record_failure(&source);
                return;
            }
            let Ok((pending_hs, ack_payload)) =
                ServerE2eeHandshake::begin_with_kdf(&first_payload, use_v2_kdf)
            else {
                state.auth_limiter.record_failure(&source);
                return;
            };
            let ack_flags = if use_v2_kdf {
                frame_flags::E2EE_V2_KDF
            } else {
                0
            };
            if write_frame(
                &mut wr_raw,
                MsgType::E2eeAck,
                ChannelId::Control,
                ack_flags,
                1,
                &ack_payload,
            )
            .await
            .is_err()
            {
                return;
            }
            let Ok(Ok((h_hdr, h_ct))) =
                tokio::time::timeout(Duration::from_secs(6), read_frame(&mut rd)).await
            else {
                state.auth_limiter.record_failure(&source);
                return;
            };
            if h_hdr.msg_type != MsgType::Hello {
                state.auth_limiter.record_failure(&source);
                return;
            }
            // Offload 100k-round PBKDF2 candidate checks to blocking pool under a bounded semaphore
            let Ok(Ok(_kdf_permit)) = tokio::time::timeout(
                Duration::from_secs(5),
                state.auth_kdf_sem.clone().acquire_owned(),
            )
            .await
            else {
                return;
            };
            let tok_temp = state.cfg.token.trim().to_string();
            let tok_perm = state.cfg.unattended_token.trim().to_string();
            let tok_vo = state.cfg.view_only_token.trim().to_string();
            // Check unattended permanent password first when both happen to be identical so permanent bypasses consent
            let opened_opt = tokio::task::spawn_blocking(move || {
                if !tok_perm.is_empty() {
                    if let Ok((s, r, pt)) = pending_hs.try_open_first_frame(&tok_perm, &h_hdr, &h_ct) {
                        return Some((s, r, pt, false, false));
                    }
                }
                if !tok_temp.is_empty() {
                    if let Ok((s, r, pt)) = pending_hs.try_open_first_frame(&tok_temp, &h_hdr, &h_ct) {
                        return Some((s, r, pt, false, true));
                    }
                }
                if !tok_vo.is_empty() {
                    if let Ok((s, r, pt)) = pending_hs.try_open_first_frame(&tok_vo, &h_hdr, &h_ct) {
                        return Some((s, r, pt, true, true));
                    }
                }
                None
            })
            .await
            .ok()
            .flatten();

            let Some((send_c, recv_c, h_pt, e2ee_vo, is_temp)) = opened_opt else {
                state.auth_limiter.record_failure(&source);
                return;
            };
            let Ok(hello) = serde_json::from_slice::<HelloPayload>(&h_pt) else {
                state.auth_limiter.record_failure(&source);
                return;
            };
            // v1.2.1+ clients omit redundant plaintext `hello.token` inside E2EE; older v1.1/v1.2.0
            // clients still send it, so verify if non-empty.
            let final_vo = if hello.token.trim().is_empty() {
                e2ee_vo
            } else {
                let Some(legacy_vo) = verify_host_token_role(&hello.token, &state.cfg) else {
                    state.auth_limiter.record_failure(&source);
                    return;
                };
                e2ee_vo || legacy_vo
            };
            (Some(recv_c), Some(send_c), hello, final_vo, is_temp)
        }
        MsgType::Hello => {
            if state.cfg.require_e2ee {
                state.auth_limiter.record_failure(&source);
                return;
            }
            let Ok(hello) = serde_json::from_slice::<HelloPayload>(&first_payload) else {
                return;
            };
            let Some(vo) = verify_host_token_role(&hello.token, &state.cfg) else {
                state.auth_limiter.record_failure(&source);
                return;
            };
            let is_perm = !state.cfg.unattended_token.trim().is_empty()
                && hello.token.trim() == state.cfg.unattended_token.trim();
            (None, None, hello, vo, !is_perm)
        }
        _ => return,
    };

    state.auth_limiter.record_success(&source);

    let mut is_view_only = token_view_only || hello.request_view_only;

    // v1.3.0 Interactive Host Consent Mode (RustDesk-style popup approval for temporary-password sessions)
    if state.cfg.require_consent_for_temp && used_temp_token {
        let cb_opt = state.consent_cb.read().ok().and_then(|g| g.clone());
        if let Some(cb) = cb_opt {
            let req_id = format!("c-{:08x}", rand::random::<u32>());
            let (ctx, crx) = tokio::sync::oneshot::channel();
            if let Ok(mut map) = state.pending_consents.lock() {
                map.insert(req_id.clone(), ctx);
            }
            cb(ConsentRequest {
                req_id: req_id.clone(),
                client_name: hello.client_name.clone(),
                source: source.clone(),
                requested_view_only: is_view_only,
                timeout_sec: 20,
            });
            let decision = tokio::time::timeout(Duration::from_secs(20), crx).await;
            if let Ok(mut map) = state.pending_consents.lock() {
                map.remove(&req_id);
            }
            match decision {
                Ok(Ok(ConsentDecision::AllowFull)) => {}
                Ok(Ok(ConsentDecision::AllowViewOnly)) => {
                    is_view_only = true;
                }
                _ => {
                    tracing::info!(source = %source, client = %hello.client_name, "Host rejected or timed out incoming consent request");
                    return;
                }
            }
        }
    }

    let can_inject_input = state.cfg.allow_input && !is_view_only;
    let session_id = format!("{:08x}", rand::random::<u32>());
    let is_e2ee = tx_cipher.is_some();
    let wr: WriterGuard = Arc::new(Mutex::new((wr_raw, 1u32, tx_cipher)));

    let monitors = state
        .monitors
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let ack = HelloAckPayload {
        session_id: session_id.clone(),
        width: state.width.load(Ordering::Relaxed) as u16,
        height: state.height.load(Ordering::Relaxed) as u16,
        tile_size: 128,
        capture_backend: state.capture_backend.clone(),
        input_backend: state.injector.backend_name().to_string(),
        exec_enabled: state.cfg.allow_exec && !is_view_only,
        view_only: is_view_only,
        codec_probe: serde_json::json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "e2ee": is_e2ee,
            "audioSupported": state.audio_supported && state.cfg.allow_audio,
            "privacySupported": state.cfg.allow_privacy_mode && !is_view_only,
            "tunnelSupported": state.cfg.allow_tcp_tunnel && !is_view_only,
            "inputAllowed": can_inject_input
        }),
        monitors,
        active_monitor: state.active_monitor.load(Ordering::Relaxed),
    };
    let ack_bytes = serde_json::to_vec(&ack).unwrap_or_default();
    if send_locked(&wr, MsgType::HelloAck, ChannelId::Control, 0, &ack_bytes)
        .await
        .is_err()
    {
        return;
    }

    if let Ok(mut sg) = state.active_sessions.write() {
        let label = if is_view_only {
            format!("{} (只读)", hello.client_name)
        } else {
            hello.client_name.clone()
        };
        sg.insert(session_id.clone(), label);
    }

    let mut rx_vid = state.frame_tx.subscribe();
    let mut rx_cur = state.cursor_tx.subscribe();
    let mut rx_aud = state.audio_tx.subscribe();
    let mut rx_chat = state.chat_tx.subscribe();
    let session_audio = Arc::new(AtomicBool::new(false));
    let session_audio_push = session_audio.clone();
    let mut rx_clip_opt = if hello.supports_clip_push {
        Some(state.clipboard_tx.subscribe())
    } else {
        None
    };
    state.force_keyframe.store(true, Ordering::Release);
    state.wake_capturer();

    let wr_push = wr.clone();
    let st_push = state.clone();
    let push_task = tokio::spawn(async move {
        const VIDEO_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
        const LAG_KF_COOLDOWN_MS: u64 = 1500;
        loop {
            tokio::select! {
                biased;
                _ = st_push.stop_notify.notified() => break,
                _ = st_push.kick_notify.notified() => break,
                chat_res = rx_chat.recv() => {
                    if let Ok(chat_bytes) = chat_res {
                        if send_locked(&wr_push, MsgType::ChatMsg, ChannelId::Control, 0, &chat_bytes).await.is_err() {
                            break;
                        }
                    }
                }
                cur_res = rx_cur.recv() => {
                    if let Ok(mut cur_bytes) = cur_res {
                        while let Ok(newer) = rx_cur.try_recv() {
                            cur_bytes = newer;
                        }
                        if send_locked(&wr_push, MsgType::CursorState, ChannelId::Cursor, 0, &cur_bytes).await.is_err() {
                            break;
                        }
                    }
                }
                aud_res = rx_aud.recv() => {
                    if let Ok(aud_bytes) = aud_res {
                        if session_audio_push.load(Ordering::Acquire) {
                            if send_locked(&wr_push, MsgType::AudioFrame, ChannelId::Audio, 0, &aud_bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                clip_res = async {
                    match rx_clip_opt.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok(clip_bytes) = clip_res {
                        if send_locked(&wr_push, MsgType::ClipboardPush, ChannelId::Control, 0, &clip_bytes).await.is_err() {
                            break;
                        }
                    }
                }
                recv_res = rx_vid.recv() => {
                    match recv_res {
                        Ok((flags, data)) => {
                            // Slow-viewer isolation: collect any already-queued frames (max 3);
                            // if a newer keyframe is buffered, discard stale pre-keyframe frames
                            // while preserving lossless delta order after the latest keyframe.
                            let mut batch = Vec::with_capacity(4);
                            batch.push((flags, data));
                            while let Ok(next) = rx_vid.try_recv() {
                                batch.push(next);
                            }
                            let start_idx = batch
                                .iter()
                                .rposition(|(f, _)| *f & frame_flags::KEY_FRAME != 0)
                                .unwrap_or(0);
                            let mut write_failed = false;
                            for (f, d) in batch.into_iter().skip(start_idx) {
                                let send_res = tokio::time::timeout(
                                    VIDEO_WRITE_TIMEOUT,
                                    send_locked(
                                        &wr_push,
                                        MsgType::VideoTileFrame,
                                        ChannelId::Video,
                                        f,
                                        &d,
                                    ),
                                )
                                .await;
                                if !matches!(send_res, Ok(Ok(()))) {
                                    write_failed = true;
                                    break;
                                }
                            }
                            if write_failed {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            // Throttle lag-induced global keyframes so one slow viewer cannot keyframe-storm fast viewers.
                            let now_ms = now_us() / 1000;
                            let prev = st_push.last_lag_kf_ms.load(Ordering::Relaxed);
                            if now_ms.saturating_sub(prev) >= LAG_KF_COOLDOWN_MS
                                && st_push
                                    .last_lag_kf_ms
                                    .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                                    .is_ok()
                            {
                                st_push.force_keyframe.store(true, Ordering::Release);
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let active_uploads: ActiveUploads = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let active_download: ActiveDownload = Arc::new(std::sync::Mutex::new(None));
    let temp_zips: TempZips = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tunnel_table = new_tunnel_table();

    loop {
        let frame_res = tokio::select! {
            _ = state.stop_notify.notified() => break,
            _ = state.kick_notify.notified() => break,
            r = read_frame_opt_cipher(&mut rd, rx_cipher.as_mut()) => r,
        };
        let Ok((hdr, payload)) = frame_res else { break };

        match hdr.msg_type {
            MsgType::Ping if payload.len() >= 8 => {
                let mut pong = vec![0u8; 16];
                pong[0..8].copy_from_slice(&payload[0..8]);
                pong[8..16].copy_from_slice(&now_us().to_le_bytes());
                let _ = send_locked(&wr, MsgType::Pong, ChannelId::Control, 0, &pong).await;
            }
            MsgType::RequestKeyFrame => {
                if payload.len() >= 3 {
                    let mw = u16::from_le_bytes([payload[0], payload[1]]) as u32;
                    let q = payload[2].clamp(30, 92);
                    let prev_fps = state.stream_fps.load(Ordering::Relaxed);
                    let fps = if payload.len() >= 4 && payload[3] >= 5 {
                        payload[3].clamp(5, 60)
                    } else {
                        prev_fps
                    };
                    update_session_stream_pref(&state, &session_id, Some((mw, q, fps)));
                }
                state.force_keyframe.store(true, Ordering::Release);
                state.wake_capturer();
            }
            MsgType::MonitorSelect if payload.len() >= 2 => {
                let target_idx = u16::from_le_bytes([payload[0], payload[1]]);
                let monitors = state
                    .monitors
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let resp = if let Some(found) = monitors.iter().find(|m| m.index == target_idx) {
                    state.active_monitor.store(target_idx, Ordering::Release);
                    state.width.store(found.width, Ordering::Release);
                    state.height.store(found.height, Ordering::Release);
                    state.injector.set_target_monitor(found);
                    state
                        .requested_monitor
                        .store(target_idx as i32, Ordering::Release);
                    state.wake_capturer();
                    for _ in 0..25 {
                        if state.requested_monitor.load(Ordering::Acquire) < 0 {
                            break;
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                    MonitorSelectAckPayload {
                        ok: true,
                        active_monitor: state.active_monitor.load(Ordering::Relaxed),
                        width: state.width.load(Ordering::Relaxed) as u16,
                        height: state.height.load(Ordering::Relaxed) as u16,
                        monitors: state
                            .monitors
                            .read()
                            .map(|g| g.clone())
                            .unwrap_or(monitors),
                    }
                } else {
                    MonitorSelectAckPayload {
                        ok: false,
                        active_monitor: state.active_monitor.load(Ordering::Relaxed),
                        width: state.width.load(Ordering::Relaxed) as u16,
                        height: state.height.load(Ordering::Relaxed) as u16,
                        monitors,
                    }
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = send_locked(
                        &wr,
                        MsgType::MonitorSelectAck,
                        ChannelId::Control,
                        0,
                        &bytes,
                    )
                    .await;
                }
            }
            MsgType::MouseEvent => {
                if can_inject_input {
                    if let Ok(ev) = MouseEventPacket::deserialize(&payload) {
                        state.injector.inject_mouse(ev);
                    }
                }
            }
            MsgType::KeyEvent => {
                if can_inject_input {
                    if let Ok(ev) = KeyEventPacket::deserialize(&payload) {
                        state.injector.inject_key(ev);
                    }
                }
            }
            MsgType::ScreenshotReq if payload.len() >= 4 => {
                let max_w = u16::from_le_bytes([payload[0], payload[1]]) as u32;
                let quality = payload[2];
                let as_png = payload[3] == 1;
                let snap_wait = state.snapshot_ready.notified();
                state.snapshot_req.store(true, Ordering::Release);
                state.wake_capturer();
                let _ = tokio::time::timeout(Duration::from_millis(260), snap_wait).await;
                let rgba = state.latest_rgba.read().await.clone();
                let w = state.width.load(Ordering::Relaxed);
                let h = state.height.load(Ordering::Relaxed);
                if let Ok(Ok((ow, oh, img))) = tokio::task::spawn_blocking(move || {
                    encode_full_screenshot(&rgba, w, h, max_w, quality, as_png)
                })
                .await
                {
                    let mut resp = Vec::with_capacity(13 + img.len());
                    resp.extend_from_slice(&(w as u16).to_le_bytes());
                    resp.extend_from_slice(&(h as u16).to_le_bytes());
                    resp.extend_from_slice(&ow.to_le_bytes());
                    resp.extend_from_slice(&oh.to_le_bytes());
                    resp.push(if as_png { 1 } else { 0 });
                    resp.extend_from_slice(&(img.len() as u32).to_le_bytes());
                    resp.extend_from_slice(&img);
                    let _ =
                        send_locked(&wr, MsgType::ScreenshotResp, ChannelId::Control, 0, &resp)
                            .await;
                }
            }
            MsgType::ClipboardGet => {
                let fallback = state.clipboard.read().await.clone();
                let os_txt = tokio::task::spawn_blocking(clipboard::get_text)
                    .await
                    .unwrap_or_default();
                let txt = if os_txt.is_empty() { fallback } else { os_txt };
                let _ = send_locked(
                    &wr,
                    MsgType::ClipboardData,
                    ChannelId::Control,
                    0,
                    txt.as_bytes(),
                )
                .await;
            }
            MsgType::ClipboardData => {
                let txt = String::from_utf8_lossy(&payload).to_string();
                if !is_view_only {
                    if !txt.is_empty() {
                        let digest: [u8; 32] = Sha256::digest(txt.as_bytes()).into();
                        if let Ok(mut g) = state.last_clip_hash.lock() {
                            *g = (true, digest);
                        }
                    }
                    *state.clipboard.write().await = txt.clone();
                    let txt_os = txt.clone();
                    let _ = tokio::task::spawn_blocking(move || clipboard::set_text(&txt_os)).await;
                }
                let _ = send_locked(
                    &wr,
                    MsgType::ClipboardData,
                    ChannelId::Control,
                    0,
                    txt.as_bytes(),
                )
                .await;
            }
            MsgType::ClipboardImageGet => {
                let fallback = state.clipboard_png.read().await.clone();
                let os_png = tokio::task::spawn_blocking(clipboard::get_image_png)
                    .await
                    .unwrap_or_default();
                let png = if os_png.is_empty() { fallback } else { os_png };
                let _ = send_locked(
                    &wr,
                    MsgType::ClipboardImageData,
                    ChannelId::Control,
                    0,
                    &png,
                )
                .await;
            }
            MsgType::ClipboardImageData => {
                let len_bytes = (payload.len() as u32).to_le_bytes();
                if !is_view_only {
                    *state.clipboard_png.write().await = payload.clone();
                    let png_os = payload;
                    let _ =
                        tokio::task::spawn_blocking(move || clipboard::set_image_png(&png_os))
                            .await;
                }
                let _ = send_locked(
                    &wr,
                    MsgType::ClipboardImageData,
                    ChannelId::Control,
                    0,
                    &len_bytes,
                )
                .await;
            }
            MsgType::FileListReq => {
                let rel = String::from_utf8_lossy(&payload);
                let resp = handle_file_list(&state.cfg.file_root, &rel);
                let _ =
                    send_locked(&wr, MsgType::FileListResp, ChannelId::File, 0, resp.as_bytes())
                        .await;
            }
            MsgType::FileUploadReq => {
                let resp = if is_view_only {
                    serde_json::json!({ "ok": false, "error": "只读观看模式禁止上传或修改文件" })
                        .to_string()
                } else {
                    handle_file_upload(&state.cfg.file_root, &payload)
                };
                let _ = send_locked(
                    &wr,
                    MsgType::FileUploadResp,
                    ChannelId::File,
                    0,
                    resp.as_bytes(),
                )
                .await;
            }
            MsgType::FileUploadChunk => {
                let resp = if is_view_only {
                    serde_json::json!({ "ok": false, "error": "只读观看模式禁止上传或修改文件" })
                        .to_string()
                } else {
                    let root = state.cfg.file_root.clone();
                    let uploads = active_uploads.clone();
                    tokio::task::spawn_blocking(move || {
                        handle_file_upload_chunk(&root, &payload, &uploads)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()
                    })
                };
                let _ = send_locked(
                    &wr,
                    MsgType::FileUploadChunkAck,
                    ChannelId::File,
                    0,
                    resp.as_bytes(),
                )
                .await;
            }
            MsgType::FileDownloadReq => {
                let rel = String::from_utf8_lossy(&payload);
                let resp = handle_file_download(&state.cfg.file_root, &rel);
                let _ =
                    send_locked(&wr, MsgType::FileDownloadResp, ChannelId::File, 0, &resp).await;
            }
            MsgType::FileDownloadChunkReq => {
                let root = state.cfg.file_root.clone();
                let dl_cache = active_download.clone();
                let resp = tokio::task::spawn_blocking(move || {
                    handle_file_download_chunk(&root, &payload, &dl_cache)
                })
                .await
                .unwrap_or_else(|e| encode_download_chunk_err(&e.to_string()));
                let _ = send_locked(
                    &wr,
                    MsgType::FileDownloadChunkResp,
                    ChannelId::File,
                    0,
                    &resp,
                )
                .await;
            }
            MsgType::FileActionReq => {
                let root = state.cfg.file_root.clone();
                let uploads = active_uploads.clone();
                let tz = temp_zips.clone();
                let resp = tokio::task::spawn_blocking(move || {
                    handle_file_action(&root, &payload, is_view_only, &uploads, &tz)
                })
                .await
                .unwrap_or_else(|e| {
                    serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()
                });
                let _ = send_locked(
                    &wr,
                    MsgType::FileActionResp,
                    ChannelId::File,
                    0,
                    resp.as_bytes(),
                )
                .await;
            }
            MsgType::ExecReq => {
                let resp = if is_view_only {
                    serde_json::json!({ "ok": false, "allowed": false, "error": "只读观看模式禁止执行命令" }).to_string()
                } else {
                    let json_str = String::from_utf8_lossy(&payload);
                    handle_guarded_exec(&state.cfg, &json_str).await
                };
                let _ =
                    send_locked(&wr, MsgType::ExecResp, ChannelId::Control, 0, resp.as_bytes())
                        .await;
            }
            MsgType::AudioControl => {
                let want =
                    !payload.is_empty() && payload[0] != 0 && state.cfg.allow_audio && state.audio_supported;
                let prev = session_audio.swap(want, Ordering::AcqRel);
                if want && !prev {
                    state.audio_listeners.fetch_add(1, Ordering::AcqRel);
                    state.wake_audio();
                } else if !want && prev {
                    let _ = state
                        .audio_listeners
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                            Some(v.saturating_sub(1))
                        });
                }
            }
            MsgType::PrivacyControl => {
                let want = !payload.is_empty() && payload[0] != 0;
                let ack = if is_view_only {
                    PrivacyAckPayload {
                        ok: false,
                        enabled: state.privacy_active.load(Ordering::Relaxed),
                        message: "只读观看模式禁止切换隐私屏".into(),
                    }
                } else if want && !state.cfg.allow_privacy_mode {
                    PrivacyAckPayload {
                        ok: false,
                        enabled: state.privacy_active.load(Ordering::Relaxed),
                        message: "被控端已关闭远程隐私屏权限".into(),
                    }
                } else {
                    match apply_privacy_state(&state, want) {
                        Ok(en) => PrivacyAckPayload {
                            ok: true,
                            enabled: en,
                            message: String::new(),
                        },
                        Err(err) => PrivacyAckPayload {
                            ok: false,
                            enabled: state.privacy_active.load(Ordering::Relaxed),
                            message: err,
                        },
                    }
                };
                if let Ok(bytes) = serde_json::to_vec(&ack) {
                    let _ = send_locked(
                        &wr,
                        MsgType::PrivacyControlAck,
                        ChannelId::Control,
                        0,
                        &bytes,
                    )
                    .await;
                }
            }
            MsgType::ChatMsg => {
                if let Ok(mut chat) = serde_json::from_slice::<ChatMessagePayload>(&payload) {
                    chat.text = chat.text.trim().chars().take(2000).collect();
                    if !chat.text.is_empty() {
                        if chat.sender.trim().is_empty() {
                            chat.sender = hello.client_name.clone();
                        }
                        if chat.ts_ms == 0 {
                            chat.ts_ms = now_us() / 1000;
                        }
                        if let Ok(g) = state.chat_cb.read() {
                            if let Some(ref cb) = *g {
                                cb(chat);
                            }
                        }
                    }
                }
            }
            MsgType::TunnelOpen => {
                let allowed = state.cfg.allow_tcp_tunnel && !is_view_only;
                handle_tunnel_open(&tunnel_table, &wr, &payload, allowed).await;
            }
            MsgType::TunnelData => {
                handle_tunnel_data(&tunnel_table, &payload).await;
            }
            MsgType::TunnelClose => {
                handle_tunnel_close(&tunnel_table, &payload).await;
            }
            _ => {}
        }
    }

    push_task.abort();
    cleanup_all_tunnels(&tunnel_table).await;
    cleanup_active_uploads(&active_uploads);
    cleanup_temp_zips(&temp_zips);
    if session_audio.swap(false, Ordering::AcqRel) {
        let _ = state
            .audio_listeners
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(1))
            });
    }
    update_session_stream_pref(&state, &session_id, None);
    let no_sessions_left = if let Ok(mut sg) = state.active_sessions.write() {
        sg.remove(&session_id);
        sg.is_empty()
    } else {
        true
    };
    if no_sessions_left {
        let _ = apply_privacy_state(&state, false);
    }
}

/// Computes the conservative common floor across all connected viewers (`min(max_w)`, `min(quality)`,
/// `min(fps)`), preventing resolution ping-pong storms when fast LAN and slow WAN viewers coexist.
fn update_session_stream_pref(
    state: &SharedState,
    session_id: &str,
    pref: Option<(u32, u8, u8)>,
) {
    let Ok(mut map) = state.session_stream_prefs.lock() else {
        return;
    };
    if let Some((mw, q, fps)) = pref {
        map.insert(session_id.to_string(), (mw, q, fps));
    } else {
        map.remove(session_id);
    }
    if map.is_empty() {
        return;
    }
    let mut min_mw_eff = u32::MAX;
    let mut min_q = 92u8;
    let mut min_fps = 60u8;
    for &(mw, q, fps) in map.values() {
        let eff_mw = if mw == 0 { u32::MAX } else { mw };
        min_mw_eff = min_mw_eff.min(eff_mw);
        min_q = min_q.min(q);
        min_fps = min_fps.min(fps);
    }
    let final_mw = if min_mw_eff == u32::MAX { 0 } else { min_mw_eff };
    state.stream_max_w.store(final_mw, Ordering::Relaxed);
    state.stream_quality.store(min_q, Ordering::Relaxed);
    state.stream_fps.store(min_fps.clamp(5, 60), Ordering::Relaxed);
}

pub(crate) async fn send_locked(
    wr: &WriterGuard,
    msg_type: MsgType,
    ch: ChannelId,
    flags: u8,
    payload: &[u8],
) -> Result<(), ctd_protocol::ProtocolError> {
    let mut guard = wr.lock().await;
    guard.1 = guard.1.wrapping_add(1);
    let seq = guard.1;
    let (ref mut stream_wr, _, ref mut cipher_opt) = *guard;
    write_frame_opt_cipher(stream_wr, cipher_opt.as_mut(), msg_type, ch, flags, seq, payload).await
}

async fn handle_guarded_exec(cfg: &HostConfig, json_str: &str) -> String {
    if !cfg.allow_exec {
        return serde_json::json!({ "ok": false, "allowed": false, "error": "Remote exec is disabled" }).to_string();
    }
    let val: serde_json::Value = serde_json::from_str(json_str).unwrap_or_default();
    let cmd = val
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let timeout_ms = val
        .get("timeoutMs")
        .and_then(|v| v.as_u64())
        .unwrap_or(5000)
        .clamp(500, 10_000);
    if cmd.is_empty()
        || cmd.len() > 256
        || cmd.contains(['&', '|', ';', '>', '<', '`', '$', '%', '^', '"', '\'', '\r', '\n'])
    {
        return serde_json::json!({ "ok": false, "allowed": false, "error": "Command blocked by guardrail" }).to_string();
    }
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let prog = parts[0].to_lowercase();
    if prog.contains(['/', '\\'])
        || !cfg
            .exec_allowlist
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&prog))
    {
        return serde_json::json!({ "ok": false, "allowed": false, "error": format!("Command '{prog}' not in allowlist") }).to_string();
    }
    // Built-in shell-free `echo` so Windows never needs `cmd.exe /C`!
    if prog == "echo" {
        let mut out = parts[1..].join(" ");
        out.push('\n');
        return serde_json::json!({
            "ok": true,
            "allowed": true,
            "exitCode": 0,
            "stdout": out,
            "stderr": "",
        })
        .to_string();
    }
    let mut c = Command::new(parts[0]);
    if parts.len() > 1 {
        c.args(&parts[1..]);
    }
    c.kill_on_drop(true);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    match tokio::time::timeout(Duration::from_millis(timeout_ms), c.output()).await {
        Ok(Ok(out)) => serde_json::json!({
            "ok": true,
            "allowed": true,
            "exitCode": out.status.code().unwrap_or(-1),
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })
        .to_string(),
        Ok(Err(e)) => {
            serde_json::json!({ "ok": false, "allowed": true, "error": e.to_string() }).to_string()
        }
        Err(_) => serde_json::json!({
            "ok": false,
            "allowed": true,
            "error": format!("Command timed out after {timeout_ms}ms")
        })
        .to_string(),
    }
}

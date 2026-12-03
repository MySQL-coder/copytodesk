#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::Engine;
use ctd_core::client::{
    ConnectInfo, ConnectParams, DownloadResult, PortForwardInfo, ScreenshotResult,
};
use ctd_core::discovery::{self, LanDiscoveredPeer};
use ctd_core::host::ConsentDecision;
use ctd_core::{clipboard, host, power, HostConfig, HostHandle, HostStatus, RemoteClient};
use ctd_protocol::{key_mod_flags, MonitorSelectAckPayload, PrivacyAckPayload};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{
    ipc::{Channel, InvokeResponseBody},
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, RwLock};
use tokio::time::{sleep, timeout, Duration, Instant};

struct AppState {
    host: Arc<Mutex<Option<HostHandle>>>,
    client: Arc<RwLock<Option<Arc<RemoteClient>>>>,
    close_to_tray: Arc<AtomicBool>,
    quitting: Arc<AtomicBool>,
}

fn default_downloads_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let d = PathBuf::from(profile).join("Downloads").join("CopyToDesk");
            if std::fs::create_dir_all(&d).is_ok() {
                return d;
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let d = PathBuf::from(home).join("Downloads").join("CopyToDesk");
            if std::fs::create_dir_all(&d).is_ok() {
                return d;
            }
        }
    }
    let fallback = std::env::temp_dir().join("CopyToDesk").join("Downloads");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

#[tauri::command]
fn get_platform_info() -> serde_json::Value {
    let launched_minimized = std::env::args().any(|a| a == "--minimized" || a == "--silent");
    serde_json::json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "mode": "tauri-native",
        "version": env!("CARGO_PKG_VERSION"),
        "downloadsDir": default_downloads_dir().to_string_lossy(),
        "sharedDir": host::default_shared_files_dir().to_string_lossy(),
        "osAutoStart": power::is_os_autostart_enabled(),
        "launchedMinimized": launched_minimized
    })
}

#[tauri::command]
fn get_os_autostart() -> Result<bool, String> {
    Ok(power::is_os_autostart_enabled())
}

#[tauri::command]
fn set_os_autostart(enabled: bool) -> Result<bool, String> {
    power::set_os_autostart_enabled(enabled)
}

#[tauri::command]
fn hide_to_tray(app: AppHandle) -> Result<bool, String> {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
        return Ok(true);
    }
    Ok(false)
}

fn toggle_privacy_curtain(app: &AppHandle, enable: bool) -> Result<bool, String> {
    let app_cl = app.clone();
    std::thread::spawn(move || {
        if enable {
            if let Some(win) = app_cl.get_webview_window("privacy-curtain") {
                let _ = win.set_content_protected(true);
                let _ = win.set_ignore_cursor_events(true);
                let _ = win.set_fullscreen(true);
                let _ = win.show();
            } else if let Ok(win) = WebviewWindowBuilder::new(
                &app_cl,
                "privacy-curtain",
                WebviewUrl::App("privacy.html".into()),
            )
            .title("CopyToDesk Privacy Screen")
            .decorations(false)
            .always_on_top(true)
            .fullscreen(true)
            .skip_taskbar(true)
            .content_protected(true)
            .focused(false)
            .build()
            {
                let _ = win.set_ignore_cursor_events(true);
            }
        } else if let Some(win) = app_cl.get_webview_window("privacy-curtain") {
            let _ = win.hide();
            let _ = win.destroy();
        }
    });
    Ok(enable)
}

#[tauri::command]
async fn start_host(
    app: AppHandle,
    state: State<'_, AppState>,
    config: HostConfig,
) -> Result<HostStatus, String> {
    let mut guard = state.host.lock().await;
    if let Some(prev) = guard.take() {
        prev.stop();
    }
    let handle = HostHandle::start(config).await?;
    let app_priv = app.clone();
    handle.set_privacy_handler(Arc::new(move |en| toggle_privacy_curtain(&app_priv, en)));
    let app_chat = app.clone();
    handle.set_chat_handler(Arc::new(move |msg| {
        let _ = app_chat.emit("host-chat-msg", &msg);
    }));
    let app_consent = app;
    handle.set_consent_handler(Arc::new(move |req| {
        show_main_window(&app_consent);
        let _ = app_consent.emit("host-consent-request", &req);
    }));
    let status = handle.status();
    *guard = Some(handle);
    Ok(status)
}

#[tauri::command]
async fn host_resolve_consent(
    state: State<'_, AppState>,
    req_id: String,
    decision: String,
) -> Result<bool, String> {
    let dec = match decision.as_str() {
        "allow_full" => ConsentDecision::AllowFull,
        "allow_view_only" => ConsentDecision::AllowViewOnly,
        _ => ConsentDecision::Reject,
    };
    let guard = state.host.lock().await;
    if let Some(h) = guard.as_ref() {
        return Ok(h.resolve_consent(&req_id, dec));
    }
    Ok(false)
}

#[tauri::command]
async fn host_send_chat(state: State<'_, AppState>, text: String) -> Result<bool, String> {
    let guard = state.host.lock().await;
    if let Some(h) = guard.as_ref() {
        h.send_chat("被控主机", &text);
        return Ok(true);
    }
    Err("本机被控服务尚未启动".into())
}

#[tauri::command]
async fn stop_host(state: State<'_, AppState>) -> Result<bool, String> {
    let mut guard = state.host.lock().await;
    if let Some(prev) = guard.take() {
        prev.stop();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
async fn host_status(state: State<'_, AppState>) -> Result<Option<HostStatus>, String> {
    let guard = state.host.lock().await;
    Ok(guard.as_ref().map(|h| h.status()))
}

#[tauri::command]
async fn host_kick_viewers(state: State<'_, AppState>) -> Result<bool, String> {
    let guard = state.host.lock().await;
    if let Some(h) = guard.as_ref() {
        h.kick_viewers();
        return Ok(true);
    }
    Ok(false)
}

async fn establish_remote_client<F, A>(
    app: AppHandle,
    state: &State<'_, AppState>,
    params: ConnectParams,
    on_raw_frame: F,
    on_raw_audio: A,
) -> Result<ConnectInfo, String>
where
    F: Fn(Vec<u8>) + Send + Sync + 'static,
    A: Fn(Vec<u8>) + Send + Sync + 'static,
{
    if let Some(prev) = state.client.write().await.take() {
        prev.disconnect();
    }
    let app_cursor = app.clone();
    let app_rtt = app.clone();
    let app_clip = app.clone();
    let app_chat = app.clone();
    let app_disc = app;
    let client = RemoteClient::connect_streaming(
        &params,
        on_raw_frame,
        on_raw_audio,
        move |cur_ev| {
            let _ = app_cursor.emit("remote-cursor", &cur_ev);
        },
        move |rtt_ms| {
            let _ = app_rtt.emit("remote-rtt", rtt_ms);
        },
        move |clip_txt| {
            let _ = app_clip.emit("remote-clipboard-push", clip_txt);
        },
        move |chat_msg| {
            let _ = app_chat.emit("remote-chat-msg", &chat_msg);
        },
        move |reason| {
            let _ = app_disc.emit("remote-disconnected", reason);
        },
    )
    .await?;

    let info = client.info.clone();
    *state.client.write().await = Some(Arc::new(client));
    Ok(info)
}

#[tauri::command]
async fn connect_remote(
    app: AppHandle,
    state: State<'_, AppState>,
    params: ConnectParams,
    frame_channel: Channel<InvokeResponseBody>,
    audio_channel: Channel<InvokeResponseBody>,
) -> Result<ConnectInfo, String> {
    establish_remote_client(
        app,
        &state,
        params,
        move |raw_frame| {
            let _ = frame_channel.send(InvokeResponseBody::Raw(raw_frame));
        },
        move |raw_audio| {
            let _ = audio_channel.send(InvokeResponseBody::Raw(raw_audio));
        },
    )
    .await
}

#[tauri::command]
async fn connect_remote_fallback(
    app: AppHandle,
    state: State<'_, AppState>,
    params: ConnectParams,
) -> Result<ConnectInfo, String> {
    let app_frames = app.clone();
    establish_remote_client(
        app,
        &state,
        params,
        move |raw_frame| {
            if let Some(tile_ev) = RemoteClient::decode_raw_frame_to_event(&raw_frame) {
                let _ = app_frames.emit("remote-tile-frame", &tile_ev);
            }
        },
        |_| {},
    )
    .await
}

#[tauri::command]
async fn remote_set_audio(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.set_audio_enabled(enabled)?;
    Ok(enabled)
}

#[tauri::command]
async fn remote_set_privacy(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<PrivacyAckPayload, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.set_privacy_mode(enabled).await
}

#[tauri::command]
async fn remote_send_chat(state: State<'_, AppState>, text: String) -> Result<bool, String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    let sender = format!("远控端 ({})", std::env::consts::OS);
    c.send_chat(&sender, &text)?;
    Ok(true)
}

#[tauri::command]
async fn remote_save_screenshot(
    state: State<'_, AppState>,
    file_name: String,
    copy_to_clipboard: bool,
) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    let shot = c.screenshot(0, 95, true).await?;
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(shot.data_base64.trim())
        .map_err(|e| e.to_string())?;

    let safe_base = Path::new(file_name.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && s != "." && s != "..")
        .unwrap_or_else(|| "CopyToDesk_Shot.png".to_string());
    let final_name = if safe_base.ends_with(".png") {
        safe_base
    } else {
        format!("{safe_base}.png")
    };

    tokio::task::spawn_blocking(move || {
        let dir = default_downloads_dir().join("Screenshots");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dest = dir.join(&final_name);
        std::fs::write(&dest, &png_bytes).map_err(|e| e.to_string())?;
        if copy_to_clipboard {
            let _ = clipboard::set_image_png(&png_bytes);
        }
        Ok(dest.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedProbeInput {
    key: String,
    mode: String,
    target: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedProbeResult {
    key: String,
    status: String, // "lan" | "online" | "offline"
}

async fn probe_single_saved(relay_addr: String, item: SavedProbeInput) -> SavedProbeResult {
    let target = item.target.trim().to_string();
    if target.is_empty() {
        return SavedProbeResult {
            key: item.key,
            status: "offline".into(),
        };
    }
    if item.mode == "direct" {
        let ok = matches!(
            timeout(
                Duration::from_millis(450),
                tokio::net::TcpStream::connect(&target)
            )
            .await,
            Ok(Ok(_))
        );
        return SavedProbeResult {
            key: item.key,
            status: if ok { "lan".into() } else { "offline".into() },
        };
    }
    if relay_addr.is_empty() {
        return SavedProbeResult {
            key: item.key,
            status: "offline".into(),
        };
    }
    let fut = async {
        let stream = tokio::net::TcpStream::connect(&relay_addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(format!("LOOKUP {target}\n").as_bytes())
            .await
            .ok()?;
        let mut line = String::new();
        reader.read_line(&mut line).await.ok()?;
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("OK LAN")?;
        for cand in rest.trim().split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if matches!(
                timeout(
                    Duration::from_millis(280),
                    tokio::net::TcpStream::connect(cand)
                )
                .await,
                Ok(Ok(_))
            ) {
                return Some("lan".to_string());
            }
        }
        Some("online".to_string())
    };
    let status = timeout(Duration::from_millis(1200), fut)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "offline".to_string());
    SavedProbeResult {
        key: item.key,
        status,
    }
}

#[tauri::command]
async fn probe_saved_devices(
    relay_addr: String,
    items: Vec<SavedProbeInput>,
) -> Result<Vec<SavedProbeResult>, String> {
    let relay_trim = relay_addr.trim().to_string();
    let mut handles = Vec::new();
    for item in items.into_iter().take(20) {
        let r = relay_trim.clone();
        handles.push(tokio::spawn(async move { probe_single_saved(r, item).await }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            out.push(res);
        }
    }
    Ok(out)
}

#[tauri::command]
async fn scan_lan_devices() -> Result<Vec<LanDiscoveredPeer>, String> {
    tokio::task::spawn_blocking(|| discovery::scan_lan_peers(discovery::DISCOVERY_UDP_PORT, 320))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_recording_chunk(
    file_name: String,
    append: bool,
    chunk_base64: String,
) -> Result<String, String> {
    let safe_base = Path::new(file_name.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && s != "." && s != "..")
        .ok_or_else(|| "Invalid recording file name".to_string())?;
    let final_name = if safe_base.ends_with(".webm") {
        safe_base
    } else {
        format!("{safe_base}.webm")
    };
    let bytes = if chunk_base64.is_empty() {
        Vec::new()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(chunk_base64.trim())
            .map_err(|e| e.to_string())?
    };

    tokio::task::spawn_blocking(move || {
        let rec_dir = default_downloads_dir().join("Recordings");
        std::fs::create_dir_all(&rec_dir).map_err(|e| e.to_string())?;
        let target = rec_dir.join(&final_name);
        let mut f = if append {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&target)
                .map_err(|e| e.to_string())?
        } else {
            std::fs::File::create(&target).map_err(|e| e.to_string())?
        };
        if !bytes.is_empty() {
            f.write_all(&bytes).map_err(|e| e.to_string())?;
        }
        f.flush().map_err(|e| e.to_string())?;
        Ok(target.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn disconnect_remote(state: State<'_, AppState>) -> Result<bool, String> {
    if let Some(prev) = state.client.write().await.take() {
        prev.disconnect();
    }
    Ok(true)
}

#[tauri::command]
async fn remote_set_stream_quality(
    state: State<'_, AppState>,
    max_width: u16,
    quality: u8,
    fps: Option<u8>,
) -> Result<(), String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.set_stream_params(max_width, quality, fps.unwrap_or(0))
}

#[tauri::command]
async fn remote_start_tunnel(
    state: State<'_, AppState>,
    local_port: u16,
    target_host: String,
    target_port: u16,
) -> Result<PortForwardInfo, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.start_port_forward(local_port, &target_host, target_port)
        .await
}

#[tauri::command]
async fn remote_stop_tunnel(state: State<'_, AppState>, local_port: u16) -> Result<bool, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    Ok(c.stop_port_forward(local_port).await)
}

#[tauri::command]
async fn remote_list_tunnels(
    state: State<'_, AppState>,
) -> Result<Vec<PortForwardInfo>, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    Ok(c.list_port_forwards().await)
}

#[tauri::command]
async fn remote_select_monitor(
    state: State<'_, AppState>,
    index: u16,
) -> Result<MonitorSelectAckPayload, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.select_monitor(index).await
}

#[tauri::command]
async fn remote_send_combo(state: State<'_, AppState>, combo: String) -> Result<(), String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;

    // Each combo is `(modifiers_vks, mod_flags, main_vk)`
    let (mods, flags, main_vk): (&[u16], u16, u16) = match combo.as_str() {
        "task_mgr" => (&[0x11, 0x10], key_mod_flags::CTRL | key_mod_flags::SHIFT, 0x1B), // Ctrl+Shift+Esc
        "ctrl_alt_del" => (&[0x11, 0x12], key_mod_flags::CTRL | key_mod_flags::ALT, 0x2E), // Ctrl+Alt+Del
        "show_desktop_win" => (&[0x5B], key_mod_flags::META, 0x44), // Win+D
        "show_desktop_mac" => (&[], 0, 0x7A), // F11 (macOS Show Desktop)
        "mission_control" => (&[], 0, 0x72), // F3 (macOS Mission Control)
        "app_switch_win" => (&[0x12], key_mod_flags::ALT, 0x09), // Alt+Tab
        "app_switch_mac" => (&[0x5B], key_mod_flags::META, 0x09), // Cmd+Tab
        "lock_win" => (&[0x5B], key_mod_flags::META, 0x4C), // Win+L
        "lock_mac" => (
            &[0x11, 0x5B],
            key_mod_flags::CTRL | key_mod_flags::META,
            0x51,
        ), // Ctrl+Cmd+Q
        _ => return Err(format!("Unknown combo: {combo}")),
    };

    for &m in mods {
        c.key_event_ext(0, m, flags, 0)?;
    }
    c.key_event_ext(0, main_vk, flags, 0)?;
    sleep(Duration::from_millis(25)).await;
    c.key_event_ext(1, main_vk, flags, 0)?;
    for &m in mods.iter().rev() {
        c.key_event_ext(1, m, 0, 0)?;
    }
    Ok(())
}

#[tauri::command]
async fn remote_screenshot(
    state: State<'_, AppState>,
    max_width: u16,
    quality: u8,
) -> Result<ScreenshotResult, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.screenshot(max_width, quality, false).await
}

#[tauri::command]
async fn remote_click(
    state: State<'_, AppState>,
    x: u32,
    y: u32,
    button: u8,
) -> Result<(), String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.click(x, y, button)
}

#[tauri::command]
async fn remote_mouse_norm(
    state: State<'_, AppState>,
    action: u8,
    button: u8,
    norm_x: u16,
    norm_y: u16,
    wheel_delta: i16,
) -> Result<(), String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.mouse_event_norm(action, button, norm_x, norm_y, wheel_delta)
}

#[tauri::command]
async fn remote_key_event(
    state: State<'_, AppState>,
    action: u8,
    vk: u16,
    flags: Option<u16>,
    unicode_char: u32,
) -> Result<(), String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.key_event_ext(action, vk, flags.unwrap_or(0), unicode_char)
}

#[tauri::command]
async fn remote_type(state: State<'_, AppState>, text: String) -> Result<(), String> {
    let guard = state.client.read().await;
    let c = guard.as_ref().ok_or_else(|| "Not connected".to_string())?;
    c.type_text(&text)
}

#[tauri::command]
fn set_close_to_tray(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    state.close_to_tray.store(enabled, Ordering::Release);
    Ok(enabled)
}

#[tauri::command]
async fn local_clipboard_get() -> Result<String, String> {
    tokio::task::spawn_blocking(clipboard::get_text)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn local_clipboard_set(text: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let _ = clipboard::set_text(&text);
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn local_clipboard_get_image() -> Result<String, String> {
    let png = tokio::task::spawn_blocking(clipboard::get_image_png)
        .await
        .map_err(|e| e.to_string())?;
    if png.is_empty() {
        return Ok(String::new());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(&png))
}

#[tauri::command]
async fn local_clipboard_set_image(png_base64: String) -> Result<bool, String> {
    let png = base64::engine::general_purpose::STANDARD
        .decode(png_base64.trim())
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || clipboard::set_image_png(&png))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remote_clipboard_get(state: State<'_, AppState>) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.clipboard_get().await
}

#[tauri::command]
async fn remote_clipboard_set(state: State<'_, AppState>, text: String) -> Result<(), String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.clipboard_set(&text).await
}

#[tauri::command]
async fn remote_clipboard_get_image(state: State<'_, AppState>) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.clipboard_get_image_base64().await
}

#[tauri::command]
async fn remote_clipboard_set_image(
    state: State<'_, AppState>,
    png_base64: String,
) -> Result<u32, String> {
    let png = base64::engine::general_purpose::STANDARD
        .decode(png_base64.trim())
        .map_err(|e| e.to_string())?;
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.clipboard_set_image_bytes(png).await
}

#[tauri::command]
async fn remote_list_dir(
    state: State<'_, AppState>,
    remote_path: String,
) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.list_dir(&remote_path).await
}

#[tauri::command]
async fn remote_upload_base64(
    state: State<'_, AppState>,
    remote_path: String,
    content_base64: String,
) -> Result<String, String> {
    let data = base64::engine::general_purpose::STANDARD
        .decode(content_base64.trim())
        .map_err(|e| e.to_string())?;
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.upload_bytes(&remote_path, &data).await
}

#[tauri::command]
async fn remote_upload_chunk(
    state: State<'_, AppState>,
    upload_id: String,
    remote_path: String,
    offset: u64,
    total_size: u64,
    eof: bool,
    chunk_base64: String,
) -> Result<String, String> {
    let chunk = if chunk_base64.is_empty() {
        Vec::new()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(chunk_base64.trim())
            .map_err(|e| e.to_string())?
    };
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.upload_chunk(&upload_id, &remote_path, offset, total_size, eof, &chunk)
        .await
}

#[tauri::command]
async fn remote_download_file(
    app: AppHandle,
    state: State<'_, AppState>,
    remote_path: String,
) -> Result<DownloadResult, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;

    let safe_name = Path::new(&remote_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && s != "." && s != "..")
        .ok_or_else(|| "Invalid remote file name".to_string())?;

    let dest = default_downloads_dir().join(&safe_name);
    let name_for_ev = safe_name.clone();
    c.download_file_to_path(&remote_path, &dest, move |transferred, total| {
        let _ = app.emit(
            "file-transfer-progress",
            serde_json::json!({
                "direction": "download",
                "name": name_for_ev,
                "transferred": transferred,
                "total": total,
            }),
        );
    })
    .await
}

#[tauri::command]
async fn remote_download_dir_zip(
    app: AppHandle,
    state: State<'_, AppState>,
    remote_path: String,
) -> Result<DownloadResult, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;

    let safe_folder = Path::new(remote_path.trim().trim_matches(['/', '\\']))
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty() && s != "." && s != "..")
        .ok_or_else(|| "Invalid remote folder name".to_string())?;
    let zip_name = format!("{safe_folder}.zip");
    let dest = default_downloads_dir().join(&zip_name);
    let name_for_ev = zip_name.clone();
    c.download_dir_as_zip_to_path(&remote_path, &dest, move |transferred, total| {
        let _ = app.emit(
            "file-transfer-progress",
            serde_json::json!({
                "direction": "download",
                "name": name_for_ev,
                "transferred": transferred,
                "total": total,
            }),
        );
    })
    .await
}

#[tauri::command]
async fn remote_file_action(
    state: State<'_, AppState>,
    action: String,
    remote_path: String,
    new_name: Option<String>,
) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.file_action(&action, &remote_path, new_name).await
}

#[tauri::command]
async fn remote_cancel_transfer(state: State<'_, AppState>) -> Result<bool, String> {
    let guard = state.client.read().await;
    if let Some(c) = guard.as_ref() {
        c.cancel_transfer();
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
fn open_downloads_dir() -> Result<String, String> {
    let dir = default_downloads_dir();
    #[cfg(target_os = "windows")]
    let res = Command::new("explorer").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(&dir).spawn();
    #[cfg(target_os = "linux")]
    let res = Command::new("xdg-open").arg(&dir).spawn();
    res.map_err(|e| e.to_string())?;
    Ok(dir.to_string_lossy().to_string())
}

#[tauri::command]
fn open_shared_dir(custom_path: String) -> Result<String, String> {
    let trimmed = custom_path.trim();
    let dir = if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        host::default_shared_files_dir()
    };
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    #[cfg(target_os = "windows")]
    let res = Command::new("explorer").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(&dir).spawn();
    #[cfg(target_os = "linux")]
    let res = Command::new("xdg-open").arg(&dir).spawn();
    res.map_err(|e| e.to_string())?;
    Ok(dir.to_string_lossy().to_string())
}

#[tauri::command]
async fn remote_exec_guarded(
    state: State<'_, AppState>,
    command: String,
) -> Result<String, String> {
    let c = state
        .client
        .read()
        .await
        .clone()
        .ok_or_else(|| "Not connected".to_string())?;
    c.exec_guarded(&command, 5000).await
}

#[tauri::command]
async fn run_diagnostics(
    state: State<'_, AppState>,
    relay_addr: String,
) -> Result<serde_json::Value, String> {
    let trimmed_relay = relay_addr.trim().to_string();
    let (relay_ok, relay_rtt_ms, relay_detail) = if trimmed_relay.is_empty() {
        (false, 0.0, "未配置中继服务器地址".to_string())
    } else {
        let t0 = Instant::now();
        match timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect(&trimmed_relay),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let mut reader = BufReader::new(stream);
                let _ = reader.get_mut().write_all(b"PING\n").await;
                let mut line = String::new();
                let ping_res =
                    timeout(Duration::from_millis(2500), reader.read_line(&mut line)).await;
                let full_ms = t0.elapsed().as_secs_f64() * 1000.0;
                if matches!(ping_res, Ok(Ok(n)) if n > 0) {
                    (
                        true,
                        full_ms,
                        format!("TCP 连通 ({:.1}ms, 响应: {})", full_ms, line.trim()),
                    )
                } else {
                    (true, tcp_ms, format!("TCP 端口可达 ({:.1}ms)", tcp_ms))
                }
            }
            Ok(Err(e)) => (false, 0.0, format!("连接失败: {e}")),
            Err(_) => (false, 0.0, "连接超时 (>4s)".to_string()),
        }
    };

    let host_st = {
        let guard = state.host.lock().await;
        guard.as_ref().map(|h| h.status())
    };

    let (cap_backend, screen_w, screen_h, mon_count, audio_ok) = if let Some(ref st) = host_st {
        (
            st.capture_backend.clone(),
            st.width,
            st.height,
            st.monitors.len(),
            st.audio_supported,
        )
    } else {
        tokio::task::spawn_blocking(|| {
            let cap = ctd_core::capture::create_capturer(false);
            let (w, h) = cap.dimensions();
            let mc = cap.monitors().len();
            let aud = ctd_core::audio::is_audio_loopback_supported(false);
            (cap.backend_name().to_string(), w, h, mc, aud)
        })
        .await
        .map_err(|e| e.to_string())?
    };

    Ok(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "relayOk": relay_ok,
        "relayRttMs": relay_rtt_ms,
        "relayDetail": relay_detail,
        "hostRunning": host_st.is_some(),
        "captureBackend": cap_backend,
        "width": screen_w,
        "height": screen_h,
        "monitors": mon_count,
        "audioSupported": audio_ok,
        "osAutoStart": power::is_os_autostart_enabled(),
        "sharedDir": host::default_shared_files_dir().to_string_lossy(),
    }))
}

/// Only allow plain official-repository URLs: no query strings, fragments, or shell metacharacters.
fn is_safe_official_url(url: &str) -> bool {
    const PREFIX: &str = "https://github.com/MySQL-coder/copytodesk";
    let Some(rest) = url.strip_prefix(PREFIX) else {
        return false;
    };
    if !(rest.is_empty() || rest.starts_with('/')) {
        return false;
    }
    url.len() <= 200
        && url
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | ':' | '.' | '-' | '_'))
}

#[tauri::command]
fn open_external_url(url: String) -> Result<bool, String> {
    let clean = url.trim();
    if !is_safe_official_url(clean) {
        return Err("Blocked external URL outside official repository".into());
    }
    // Never route through `cmd /C start`: cmd.exe would interpret `&`, `|`, `^` in the URL.
    #[cfg(target_os = "windows")]
    let res = Command::new("explorer.exe").arg(clean).spawn();
    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(clean).spawn();
    #[cfg(target_os = "linux")]
    let res = Command::new("xdg-open").arg(clean).spawn();
    res.map_err(|e| e.to_string())?;
    Ok(true)
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn main() {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .try_init();
    tracing::info!("CopyToDesk desktop starting (v{})", env!("CARGO_PKG_VERSION"));

    tauri::Builder::default()
        .manage(AppState {
            host: Arc::new(Mutex::new(None)),
            client: Arc::new(RwLock::new(None)),
            close_to_tray: Arc::new(AtomicBool::new(true)),
            quitting: Arc::new(AtomicBool::new(false)),
        })
        .setup(|app| {
            let show_item =
                MenuItem::with_id(app, "show", "显示 CopyToDesk 主界面", true, None::<&str>)?;
            let unblank_item = MenuItem::with_id(
                app,
                "unblank",
                "恢复本地屏幕显示（关闭隐私屏）",
                true,
                None::<&str>,
            )?;
            let kick_item =
                MenuItem::with_id(app, "kick", "一键断开当前远控会话", true, None::<&str>)?;
            let quit_item =
                MenuItem::with_id(app, "quit", "彻底退出 CopyToDesk", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &unblank_item, &kick_item, &quit_item])?;

            let mut builder = TrayIconBuilder::with_id("ctd-tray")
                .tooltip("CopyToDesk — 远程控制工作台")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "show" => show_main_window(app_handle),
                    "unblank" => {
                        let _ = toggle_privacy_curtain(app_handle, false);
                        let st_host = app_handle.state::<AppState>().host.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(h) = st_host.lock().await.as_ref() {
                                let _ = h.set_privacy_mode(false);
                            }
                        });
                    }
                    "kick" => {
                        let st_host = app_handle.state::<AppState>().host.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(h) = st_host.lock().await.as_ref() {
                                h.kick_viewers();
                            }
                        });
                    }
                    "quit" => {
                        let st = app_handle.state::<AppState>();
                        st.quitting.store(true, Ordering::Release);
                        let host_arc = st.host.clone();
                        let client_arc = st.client.clone();
                        let ah = app_handle.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(h) = host_arc.lock().await.take() {
                                h.stop();
                            }
                            if let Some(c) = client_arc.write().await.take() {
                                c.disconnect();
                            }
                            ah.exit(0);
                        });
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                builder = builder.icon(icon);
            }
            let _tray = builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let st = window.state::<AppState>();
                    if !st.quitting.load(Ordering::Acquire)
                        && st.close_to_tray.load(Ordering::Acquire)
                    {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            get_os_autostart,
            set_os_autostart,
            hide_to_tray,
            set_close_to_tray,
            start_host,
            stop_host,
            host_status,
            host_kick_viewers,
            host_send_chat,
            host_resolve_consent,
            probe_saved_devices,
            scan_lan_devices,
            connect_remote,
            connect_remote_fallback,
            disconnect_remote,
            remote_set_stream_quality,
            remote_start_tunnel,
            remote_stop_tunnel,
            remote_list_tunnels,
            remote_set_audio,
            remote_set_privacy,
            remote_send_chat,
            remote_save_screenshot,
            remote_select_monitor,
            remote_send_combo,
            remote_screenshot,
            remote_click,
            remote_mouse_norm,
            remote_key_event,
            remote_type,
            local_clipboard_get,
            local_clipboard_set,
            local_clipboard_get_image,
            local_clipboard_set_image,
            remote_clipboard_get,
            remote_clipboard_set,
            remote_clipboard_get_image,
            remote_clipboard_set_image,
            remote_list_dir,
            remote_upload_base64,
            remote_upload_chunk,
            remote_download_file,
            remote_download_dir_zip,
            remote_file_action,
            remote_cancel_transfer,
            save_recording_chunk,
            open_downloads_dir,
            open_shared_dir,
            open_external_url,
            run_diagnostics,
            remote_exec_guarded
        ])
        .run(tauri::generate_context!())
        .expect("error while running CopyToDesk desktop app");
}

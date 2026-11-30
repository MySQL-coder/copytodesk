//! Real-time low-latency system audio loopback capture + IMA-ADPCM 4:1 codec (v0.9.0 P6):
//! - Windows: Zero-dependency COM WASAPI Loopback (`IMMDeviceEnumerator` -> `IAudioClient` `AUDCLNT_STREAMFLAGS_LOOPBACK`)
//! - Linux: PulseAudio / PipeWire default sink monitor via `parec`
//! - Packet-independent 24 kHz mono IMA-ADPCM (`492 B` per `40ms` frame, ~12 KB/s) with automatic silence suppression.

use ctd_protocol::AudioFramePacket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

pub const TARGET_SAMPLE_RATE: u32 = 24_000;
pub const FRAME_SAMPLES: usize = 960; // 40ms @ 24kHz mono

const IMA_INDEX_TABLE: [i32; 16] = [
    -1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8,
];

const IMA_STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

pub struct ImaAdpcmState {
    pub predictor: i32,
    pub step_index: i32,
}

impl Default for ImaAdpcmState {
    fn default() -> Self {
        Self {
            predictor: 0,
            step_index: 0,
        }
    }
}

impl ImaAdpcmState {
    pub fn encode_frame(&mut self, pcm: &[i16], sample_rate: u32) -> AudioFramePacket {
        let init_pred = self.predictor.clamp(-32768, 32767) as i16;
        let init_idx = self.step_index.clamp(0, 88) as u8;
        let mut out = Vec::with_capacity(pcm.len().div_ceil(2));
        let mut low_nibble: Option<u8> = None;

        for &sample in pcm {
            let step = IMA_STEP_TABLE[self.step_index as usize];
            let mut diff = (sample as i32) - self.predictor;
            let mut code = if diff < 0 {
                diff = -diff;
                8u8
            } else {
                0u8
            };
            let mut vpdiff = step >> 3;
            if diff >= step {
                code |= 4;
                diff -= step;
                vpdiff += step;
            }
            if diff >= (step >> 1) {
                code |= 2;
                diff -= step >> 1;
                vpdiff += step >> 1;
            }
            if diff >= (step >> 2) {
                code |= 1;
                vpdiff += step >> 2;
            }

            if (code & 8) != 0 {
                self.predictor -= vpdiff;
            } else {
                self.predictor += vpdiff;
            }
            self.predictor = self.predictor.clamp(-32768, 32767);
            self.step_index = (self.step_index + IMA_INDEX_TABLE[code as usize]).clamp(0, 88);

            if let Some(lo) = low_nibble.take() {
                out.push(lo | (code << 4));
            } else {
                low_nibble = Some(code & 0x0f);
            }
        }
        if let Some(lo) = low_nibble {
            out.push(lo);
        }

        AudioFramePacket {
            sample_rate,
            channels: 1,
            encoding: 1,
            sample_count: pcm.len() as u16,
            predictor: init_pred,
            step_index: init_idx,
            data: out,
        }
    }
}

pub fn decode_ima_adpcm(pkt: &AudioFramePacket) -> Vec<i16> {
    let count = pkt.sample_count as usize;
    let mut out = Vec::with_capacity(count);
    let mut pred = pkt.predictor as i32;
    let mut idx = (pkt.step_index as i32).clamp(0, 88);

    for i in 0..count {
        let byte_idx = i >> 1;
        if byte_idx >= pkt.data.len() {
            break;
        }
        let code = if (i & 1) == 0 {
            pkt.data[byte_idx] & 0x0f
        } else {
            (pkt.data[byte_idx] >> 4) & 0x0f
        };
        let step = IMA_STEP_TABLE[idx as usize];
        let mut vpdiff = step >> 3;
        if (code & 4) != 0 {
            vpdiff += step;
        }
        if (code & 2) != 0 {
            vpdiff += step >> 1;
        }
        if (code & 1) != 0 {
            vpdiff += step >> 2;
        }
        if (code & 8) != 0 {
            pred -= vpdiff;
        } else {
            pred += vpdiff;
        }
        pred = pred.clamp(-32768, 32767);
        idx = (idx + IMA_INDEX_TABLE[code as usize]).clamp(0, 88);
        out.push(pred as i16);
    }
    out
}

pub fn is_audio_loopback_supported(force_synthetic: bool) -> bool {
    if force_synthetic {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        return std::process::Command::new("parec")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

#[allow(dead_code)]
fn is_nearly_silent(samples: &[i16]) -> bool {
    let mut peak = 0i32;
    for &s in samples {
        let a = (s as i32).abs();
        if a > peak {
            peak = a;
            if peak >= 20 {
                return false;
            }
        }
    }
    true
}

/// Spawns the on-demand system audio loopback thread (sleeps with zero CPU until `active_listeners > 0`).
pub fn spawn_audio_loopback(
    running: Arc<AtomicBool>,
    active_listeners: Arc<AtomicUsize>,
    audio_tx: broadcast::Sender<Vec<u8>>,
    force_synthetic: bool,
) -> std::thread::Thread {
    let join = std::thread::spawn(move || {
        if force_synthetic {
            run_synthetic_audio_loop(&running, &active_listeners, &audio_tx);
            return;
        }
        #[cfg(target_os = "windows")]
        {
            run_windows_wasapi_loop(&running, &active_listeners, &audio_tx);
        }
        #[cfg(target_os = "linux")]
        {
            run_linux_parec_loop(&running, &active_listeners, &audio_tx);
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            while running.load(Ordering::Relaxed) {
                std::thread::park_timeout(std::time::Duration::from_secs(1));
            }
        }
    });
    join.thread().clone()
}

fn run_synthetic_audio_loop(
    running: &AtomicBool,
    active_listeners: &AtomicUsize,
    audio_tx: &broadcast::Sender<Vec<u8>>,
) {
    let mut adpcm = ImaAdpcmState::default();
    let mut phase = 0.0f32;
    let step = std::f32::consts::TAU * 440.0 / (TARGET_SAMPLE_RATE as f32);
    let mut pcm = [0i16; FRAME_SAMPLES];

    while running.load(Ordering::Relaxed) {
        if active_listeners.load(Ordering::Acquire) == 0 {
            std::thread::park_timeout(std::time::Duration::from_millis(200));
            continue;
        }
        for slot in pcm.iter_mut() {
            *slot = (phase.sin() * 6000.0) as i16;
            phase = (phase + step) % std::f32::consts::TAU;
        }
        let pkt = adpcm.encode_frame(&pcm, TARGET_SAMPLE_RATE);
        let _ = audio_tx.send(pkt.serialize());
        std::thread::park_timeout(std::time::Duration::from_millis(40));
    }
}

#[cfg(target_os = "linux")]
fn run_linux_parec_loop(
    running: &AtomicBool,
    active_listeners: &AtomicUsize,
    audio_tx: &broadcast::Sender<Vec<u8>>,
) {
    use std::io::Read;
    use std::process::{Command, Stdio};

    while running.load(Ordering::Relaxed) {
        if active_listeners.load(Ordering::Acquire) == 0 {
            std::thread::park_timeout(std::time::Duration::from_millis(250));
            continue;
        }

        let monitor_source = Command::new("pactl")
            .arg("get-default-sink")
            .output()
            .ok()
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(format!("{s}.monitor"))
                }
            })
            .unwrap_or_else(|| "@DEFAULT_MONITOR@".to_string());

        let Ok(mut child) = Command::new("parec")
            .args([
                "--raw",
                "--format=s16le",
                "--rate=24000",
                "--channels=1",
                "--latency-msec=40",
                &monitor_source,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            std::thread::park_timeout(std::time::Duration::from_secs(2));
            continue;
        };

        let mut adpcm = ImaAdpcmState::default();
        if let Some(mut stdout) = child.stdout.take() {
            let mut raw = [0u8; FRAME_SAMPLES * 2];
            let mut pcm = [0i16; FRAME_SAMPLES];
            while running.load(Ordering::Relaxed) && active_listeners.load(Ordering::Acquire) > 0 {
                if stdout.read_exact(&mut raw).is_err() {
                    break;
                }
                for i in 0..FRAME_SAMPLES {
                    pcm[i] = i16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                }
                if !is_nearly_silent(&pcm) {
                    let pkt = adpcm.encode_frame(&pcm, TARGET_SAMPLE_RATE);
                    let _ = audio_tx.send(pkt.serialize());
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(target_os = "windows")]
fn run_windows_wasapi_loop(
    running: &AtomicBool,
    active_listeners: &AtomicUsize,
    audio_tx: &broadcast::Sender<Vec<u8>>,
) {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    const CLSID_MMDEVICE_ENUMERATOR: Guid = Guid {
        d1: 0xbcde0395,
        d2: 0xe52f,
        d3: 0x467c,
        d4: [0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e],
    };
    const IID_IMMDEVICE_ENUMERATOR: Guid = Guid {
        d1: 0xa95664d2,
        d2: 0x9614,
        d3: 0x4f35,
        d4: [0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6],
    };
    const IID_IAUDIOCLIENT: Guid = Guid {
        d1: 0x1cb9ad4c,
        d2: 0xdbfa,
        d3: 0x4c32,
        d4: [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2],
    };
    const IID_IAUDIOCAPTURECLIENT: Guid = Guid {
        d1: 0xc8adbd64,
        d2: 0xe71e,
        d3: 0x48a0,
        d4: [0xa4, 0xde, 0x18, 0x5c, 0x39, 0x5c, 0xd3, 0x17],
    };

    const CLSCTX_ALL: u32 = 23;
    const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
    const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn CoTaskMemFree(pv: *mut c_void);
        fn CoUninitialize();
    }

    unsafe fn vtbl_slot(obj: *mut c_void, idx: usize) -> *const c_void {
        let vtbl = *(obj as *const *const *const c_void);
        *vtbl.add(idx)
    }

    unsafe fn com_release(obj: *mut c_void) {
        if !obj.is_null() {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtbl_slot(obj, 2));
            let _ = f(obj);
        }
    }

    unsafe {
        let _ = CoInitializeEx(null_mut(), 0); // COINIT_MULTITHREADED
    }

    while running.load(Ordering::Relaxed) {
        if active_listeners.load(Ordering::Acquire) == 0 {
            std::thread::park_timeout(Duration::from_millis(250));
            continue;
        }

        unsafe {
            let mut p_enum: *mut c_void = null_mut();
            if CoCreateInstance(
                &CLSID_MMDEVICE_ENUMERATOR,
                null_mut(),
                CLSCTX_ALL,
                &IID_IMMDEVICE_ENUMERATOR,
                &mut p_enum,
            ) < 0
                || p_enum.is_null()
            {
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            // Slot 4: GetDefaultAudioEndpoint(eRender=0, eConsole=0, &p_dev)
            let get_ep: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(p_enum, 4));
            let mut p_dev: *mut c_void = null_mut();
            if get_ep(p_enum, 0, 0, &mut p_dev) < 0 || p_dev.is_null() {
                com_release(p_enum);
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            // Slot 3: Activate(&IID_IAUDIOCLIENT, CLSCTX_ALL, null, &p_client)
            let activate: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                u32,
                *const c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtbl_slot(p_dev, 3));
            let mut p_client: *mut c_void = null_mut();
            if activate(p_dev, &IID_IAUDIOCLIENT, CLSCTX_ALL, null(), &mut p_client) < 0
                || p_client.is_null()
            {
                com_release(p_dev);
                com_release(p_enum);
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            // Slot 8: GetMixFormat(&p_fmt)
            let get_mix: unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> i32 =
                std::mem::transmute(vtbl_slot(p_client, 8));
            let mut p_fmt: *mut u8 = null_mut();
            if get_mix(p_client, &mut p_fmt) < 0 || p_fmt.is_null() {
                com_release(p_client);
                com_release(p_dev);
                com_release(p_enum);
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            let fmt_slice = std::slice::from_raw_parts(p_fmt, 40);
            let w_format_tag = u16::from_le_bytes([fmt_slice[0], fmt_slice[1]]);
            let n_channels = u16::from_le_bytes([fmt_slice[2], fmt_slice[3]]).max(1) as usize;
            let src_rate =
                u32::from_le_bytes([fmt_slice[4], fmt_slice[5], fmt_slice[6], fmt_slice[7]]).max(8000);
            let block_align = u16::from_le_bytes([fmt_slice[12], fmt_slice[13]]).max(2) as usize;
            let bits_per_sample = u16::from_le_bytes([fmt_slice[14], fmt_slice[15]]);
            let is_float = if w_format_tag == 0x0003 {
                true
            } else if w_format_tag == 0xFFFE {
                let sub_tag = u32::from_le_bytes([
                    fmt_slice[24],
                    fmt_slice[25],
                    fmt_slice[26],
                    fmt_slice[27],
                ]);
                sub_tag == 3
            } else {
                false
            };

            // Slot 3: Initialize(AUDCLNT_SHAREMODE_SHARED=0, LOOPBACK, 100ms=1_000_000, 0, p_fmt, null)
            let init_fn: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                i64,
                i64,
                *const u8,
                *const Guid,
            ) -> i32 = std::mem::transmute(vtbl_slot(p_client, 3));
            let init_hr = init_fn(
                p_client,
                0,
                AUDCLNT_STREAMFLAGS_LOOPBACK,
                1_000_000,
                0,
                p_fmt,
                null(),
            );
            CoTaskMemFree(p_fmt as *mut c_void);
            if init_hr < 0 {
                com_release(p_client);
                com_release(p_dev);
                com_release(p_enum);
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            // Slot 14: GetService(&IID_IAUDIOCAPTURECLIENT, &p_cap)
            let get_svc: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(vtbl_slot(p_client, 14));
            let mut p_cap: *mut c_void = null_mut();
            if get_svc(p_client, &IID_IAUDIOCAPTURECLIENT, &mut p_cap) < 0 || p_cap.is_null() {
                com_release(p_client);
                com_release(p_dev);
                com_release(p_enum);
                std::thread::park_timeout(Duration::from_secs(2));
                continue;
            }

            // Slot 10: Start() / Slot 11: Stop()
            let start_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(p_client, 10));
            let stop_fn: unsafe extern "system" fn(*mut c_void) -> i32 =
                std::mem::transmute(vtbl_slot(p_client, 11));
            // CaptureClient slots: 3=GetBuffer, 4=ReleaseBuffer, 5=GetNextPacketSize
            let next_pkt: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                std::mem::transmute(vtbl_slot(p_cap, 5));
            let get_buf: unsafe extern "system" fn(
                *mut c_void,
                *mut *mut u8,
                *mut u32,
                *mut u32,
                *mut u64,
                *mut u64,
            ) -> i32 = std::mem::transmute(vtbl_slot(p_cap, 3));
            let rel_buf: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                std::mem::transmute(vtbl_slot(p_cap, 4));

            if start_fn(p_client) >= 0 {
                let mut adpcm = ImaAdpcmState::default();
                let mut mono_accum: Vec<i16> = Vec::with_capacity(FRAME_SAMPLES * 2);
                let step_ratio = (src_rate as f64) / (TARGET_SAMPLE_RATE as f64);
                let mut src_pos = 0.0f64;

                while running.load(Ordering::Relaxed) && active_listeners.load(Ordering::Acquire) > 0
                {
                    let mut pkt_frames = 0u32;
                    if next_pkt(p_cap, &mut pkt_frames) < 0 {
                        break;
                    }
                    if pkt_frames == 0 {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }

                    while pkt_frames > 0 {
                        let mut data_ptr: *mut u8 = null_mut();
                        let mut frames_avail = 0u32;
                        let mut flags = 0u32;
                        let mut dev_pos = 0u64;
                        let mut qpc_pos = 0u64;
                        if get_buf(
                            p_cap,
                            &mut data_ptr,
                            &mut frames_avail,
                            &mut flags,
                            &mut dev_pos,
                            &mut qpc_pos,
                        ) < 0
                        {
                            pkt_frames = 0;
                            break;
                        }

                        let nf = frames_avail as usize;
                        if nf > 0 {
                            let silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 || data_ptr.is_null();
                            let raw_bytes = if silent {
                                &[][..]
                            } else {
                                std::slice::from_raw_parts(data_ptr, nf * block_align)
                            };

                            while (src_pos as usize) < nf {
                                let fi = src_pos as usize;
                                let sample_i16 = if silent {
                                    0i16
                                } else {
                                    let frame_off = fi * block_align;
                                    let mut sum = 0.0f32;
                                    for ch in 0..n_channels {
                                        let v = if is_float && bits_per_sample == 32 {
                                            let off = frame_off + ch * 4;
                                            f32::from_le_bytes([
                                                raw_bytes[off],
                                                raw_bytes[off + 1],
                                                raw_bytes[off + 2],
                                                raw_bytes[off + 3],
                                            ])
                                        } else if bits_per_sample == 16 {
                                            let off = frame_off + ch * 2;
                                            (i16::from_le_bytes([raw_bytes[off], raw_bytes[off + 1]])
                                                as f32)
                                                / 32768.0
                                        } else if bits_per_sample == 32 {
                                            let off = frame_off + ch * 4;
                                            (i32::from_le_bytes([
                                                raw_bytes[off],
                                                raw_bytes[off + 1],
                                                raw_bytes[off + 2],
                                                raw_bytes[off + 3],
                                            ]) as f32)
                                                / 2_147_483_648.0
                                        } else {
                                            0.0
                                        };
                                        sum += v;
                                    }
                                    let mono = (sum / (n_channels as f32)).clamp(-1.0, 1.0);
                                    (mono * 32767.0) as i16
                                };
                                mono_accum.push(sample_i16);
                                src_pos += step_ratio;
                            }
                            src_pos = (src_pos - (nf as f64)).max(0.0);
                        }

                        let _ = rel_buf(p_cap, frames_avail);

                        while mono_accum.len() >= FRAME_SAMPLES {
                            let chunk: Vec<i16> = mono_accum.drain(0..FRAME_SAMPLES).collect();
                            if !is_nearly_silent(&chunk) {
                                let pkt = adpcm.encode_frame(&chunk, TARGET_SAMPLE_RATE);
                                let _ = audio_tx.send(pkt.serialize());
                            }
                        }

                        if next_pkt(p_cap, &mut pkt_frames) < 0 {
                            break;
                        }
                    }
                }
                let _ = stop_fn(p_client);
            }

            com_release(p_cap);
            com_release(p_client);
            com_release(p_dev);
            com_release(p_enum);
        }
    }

    unsafe {
        CoUninitialize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ima_adpcm_encode_decode_sine_fidelity() {
        let mut enc = ImaAdpcmState::default();
        let mut orig = Vec::with_capacity(FRAME_SAMPLES);
        for i in 0..FRAME_SAMPLES {
            let t = (i as f32) / (TARGET_SAMPLE_RATE as f32);
            orig.push(((t * 440.0 * std::f32::consts::TAU).sin() * 14000.0) as i16);
        }
        let pkt = enc.encode_frame(&orig, TARGET_SAMPLE_RATE);
        assert_eq!(pkt.data.len(), FRAME_SAMPLES / 2);
        let raw = pkt.serialize();
        let pkt2 = AudioFramePacket::deserialize(&raw).unwrap();
        let dec = decode_ima_adpcm(&pkt2);
        assert_eq!(dec.len(), FRAME_SAMPLES);

        // Verify mean absolute error on smooth 440Hz tone is tiny (< 3% of full scale)
        let mae: f64 = orig
            .iter()
            .zip(dec.iter())
            .skip(16)
            .map(|(&a, &b)| ((a as i32) - (b as i32)).unsigned_abs() as f64)
            .sum::<f64>()
            / ((FRAME_SAMPLES - 16) as f64);
        assert!(mae < 600.0, "IMA-ADPCM MAE too high: {mae}");
    }
}

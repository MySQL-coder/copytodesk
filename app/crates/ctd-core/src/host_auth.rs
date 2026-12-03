//! Host authentication primitives (v1.2.0 modularized from `host.rs`):
//! - Per-source sliding-window brute-force rate limiter (`AuthRateLimiter`)
//! - Password strength / legacy-default validation (`validate_token`)
//! - Constant-time multi-role token verification (`verify_host_token_role`)
//! - Relay device ownership key derivation (`compute_ownership_proof`)

use crate::host::HostConfig;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use tokio::time::{Duration, Instant};

const AUTH_WINDOW: Duration = Duration::from_secs(60);
const AUTH_MAX_FAILURES: usize = 5;
const AUTH_COOLDOWN: Duration = Duration::from_secs(15);
const AUTH_MAX_TRACKED_SOURCES: usize = 4096;

#[derive(Default)]
struct AuthBucket {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

/// Per-source sliding-window brute-force limiter (5 failures in 60s -> 15s cooldown for that source only).
/// Keyed by remote IP so one attacker cannot lock the owner out of their own machine.
pub struct AuthRateLimiter {
    inner: std::sync::Mutex<HashMap<String, AuthBucket>>,
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn is_locked_out(&self, source: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(b) = g.get_mut(source) {
            if let Some(until) = b.locked_until {
                if now < until {
                    return true;
                }
                b.locked_until = None;
            }
        }
        false
    }

    pub fn record_failure(&self, source: &str) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        if g.len() >= AUTH_MAX_TRACKED_SOURCES && !g.contains_key(source) {
            g.retain(|_, b| {
                b.locked_until.map(|u| u > now).unwrap_or(false)
                    || b
                        .failures
                        .back()
                        .map(|t| now.duration_since(*t) <= AUTH_WINDOW)
                        .unwrap_or(false)
            });
        }
        let b = g.entry(source.to_string()).or_default();
        while let Some(&front) = b.failures.front() {
            if now.duration_since(front) > AUTH_WINDOW {
                b.failures.pop_front();
            } else {
                break;
            }
        }
        b.failures.push_back(now);
        if b.failures.len() >= AUTH_MAX_FAILURES {
            b.locked_until = Some(now + AUTH_COOLDOWN);
        }
    }

    pub fn record_success(&self, source: &str) {
        let mut g = self.inner.lock().unwrap();
        g.remove(source);
    }
}

/// Minimum length for any access password accepted by the Host.
pub const MIN_TOKEN_LEN: usize = 6;
/// Legacy shipped default password that must never be accepted again.
const LEGACY_DEFAULT_TOKEN: &str = "demo123";

pub(crate) fn validate_token(label: &str, token: &str, required: bool) -> Result<(), String> {
    let t = token.trim();
    if t.is_empty() {
        return if required {
            Err(format!("{label}不能为空"))
        } else {
            Ok(())
        };
    }
    if t.chars().count() < MIN_TOKEN_LEN {
        return Err(format!("{label}至少需要 {MIN_TOKEN_LEN} 位"));
    }
    if t == LEGACY_DEFAULT_TOKEN {
        return Err(format!("{label}不能使用旧版默认值 demo123，请更换"));
    }
    Ok(())
}

pub(crate) fn constant_time_token_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= ha[i] ^ hb[i];
    }
    diff == 0 && a.len() == b.len()
}

/// Returns `Some(false)` for full-access passwords, `Some(true)` for view-only password, or `None` if invalid.
pub(crate) fn verify_host_token_role(provided: &str, cfg: &HostConfig) -> Option<bool> {
    let prov = provided.trim();
    if prov.is_empty() {
        return None;
    }
    let temp = cfg.token.trim();
    if !temp.is_empty() && constant_time_token_eq(prov, temp) {
        return Some(false);
    }
    let perm = cfg.unattended_token.trim();
    if !perm.is_empty() && constant_time_token_eq(prov, perm) {
        return Some(false);
    }
    let vo = cfg.view_only_token.trim();
    if !vo.is_empty() && constant_time_token_eq(prov, vo) {
        return Some(true);
    }
    None
}

pub(crate) fn compute_ownership_proof(device_id: &str, device_secret: &str) -> Option<String> {
    let trimmed = device_secret.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"CTD-OWN-v1:");
    h.update(device_id.as_bytes());
    h.update(b":");
    h.update(trimmed.as_bytes());
    Some(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_is_per_source_and_clears_on_success() {
        let lim = AuthRateLimiter::new();
        let attacker = "relay:203.0.113.9";
        let owner = "direct:192.168.1.20";
        for _ in 0..4 {
            assert!(!lim.is_locked_out(attacker));
            lim.record_failure(attacker);
        }
        assert!(!lim.is_locked_out(attacker));
        lim.record_failure(attacker);
        assert!(lim.is_locked_out(attacker));
        assert!(!lim.is_locked_out(owner));
        lim.record_success(attacker);
        assert!(!lim.is_locked_out(attacker));
    }

    #[test]
    fn token_validation_rejects_weak_and_legacy_defaults() {
        assert!(validate_token("t", "", true).is_err());
        assert!(validate_token("t", "", false).is_ok());
        assert!(validate_token("t", "abc12", true).is_err());
        assert!(validate_token("t", "demo123", true).is_err());
        assert!(validate_token("t", "k7m2xq9p", true).is_ok());
    }
}

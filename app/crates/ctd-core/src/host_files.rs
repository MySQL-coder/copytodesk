//! Sandboxed file manager, streaming chunked upload/download caches & ZIP dispatch
//! (v1.2.0 modularized from `host.rs`).

use ctd_protocol::{DownloadChunkReq, FileActionPayload, UploadChunkMeta, FILE_CHUNK_SIZE};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

pub(crate) const MAX_UPLOAD_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB safety cap

pub(crate) fn resolve_sandboxed(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let clean = rel.trim_start_matches(['/', '\\']);
    let mut normal_parts = Vec::new();
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(p) => normal_parts.push(p.to_os_string()),
            Component::CurDir => {}
            _ => return Err("Path escapes sandbox fileRoot".into()),
        }
    }

    let canon_root_opt = root.canonicalize().ok();
    let mut cur = root.to_path_buf();
    for part in normal_parts {
        cur.push(part);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err("Symlinks and junctions inside sandbox fileRoot are forbidden".into());
            }
            if let (Some(ref canon_root), Ok(canon_cur)) = (&canon_root_opt, cur.canonicalize()) {
                if !canon_cur.starts_with(canon_root) {
                    return Err("Resolved path escapes canonical sandbox fileRoot".into());
                }
            }
        }
    }
    Ok(cur)
}

pub(crate) fn handle_file_list(root: &Path, rel: &str) -> String {
    let dir = match resolve_sandboxed(root, rel) {
        Ok(d) => d,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return serde_json::json!({ "ok": false, "error": "Directory not found" }).to_string();
    };
    let mut entries = Vec::new();
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if name.ends_with(".ctdpart") || name.starts_with(".ctdtemp_") {
            continue;
        }
        let meta = item.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta
            .as_ref()
            .map(|m| if is_dir { 0 } else { m.len() })
            .unwrap_or(0);
        entries.push(serde_json::json!({
            "name": name,
            "isDir": is_dir,
            "size": size
        }));
    }
    entries.sort_by(|a, b| {
        let ad = a.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
        let bd = b.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
        bd.cmp(&ad).then_with(|| {
            let an = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let bn = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
            an.cmp(bn)
        })
    });
    serde_json::json!({ "ok": true, "path": rel, "root": root.to_string_lossy(), "entries": entries }).to_string()
}

pub(crate) fn handle_file_upload(root: &Path, payload: &[u8]) -> String {
    if payload.len() < 66 {
        return serde_json::json!({ "ok": false, "error": "Short upload packet" }).to_string();
    }
    let path_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if 2 + path_len + 64 > payload.len() {
        return serde_json::json!({ "ok": false, "error": "Truncated upload header" }).to_string();
    }
    let rel = String::from_utf8_lossy(&payload[2..2 + path_len]).to_string();
    let expected =
        String::from_utf8_lossy(&payload[2 + path_len..2 + path_len + 64]).to_lowercase();
    let data = &payload[2 + path_len + 64..];
    let actual = hex::encode(Sha256::digest(data));
    if expected != actual {
        return serde_json::json!({ "ok": false, "error": "SHA-256 mismatch" }).to_string();
    }
    let target = match resolve_sandboxed(root, &rel) {
        Ok(t) => t,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::write(&target, data) {
        Ok(_) => serde_json::json!({ "ok": true, "path": rel, "bytes": data.len(), "sha256": actual }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

pub(crate) struct ActiveUpload {
    part_path: PathBuf,
    writer: BufWriter<std::fs::File>,
    hasher: Sha256,
    next_offset: u64,
}

pub(crate) type ActiveUploads = Arc<std::sync::Mutex<HashMap<String, ActiveUpload>>>;
pub(crate) type TempZips = Arc<std::sync::Mutex<Vec<PathBuf>>>;

pub(crate) fn cleanup_temp_zips(temp_zips: &TempZips) {
    if let Ok(mut list) = temp_zips.lock() {
        for p in list.drain(..) {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(crate) fn cleanup_active_uploads(uploads: &ActiveUploads) {
    if let Ok(mut map) = uploads.lock() {
        for (_, active) in map.drain() {
            let part_path = active.part_path;
            drop(active.writer);
            let _ = std::fs::remove_file(&part_path);
        }
    }
}

pub(crate) fn drop_active_upload_by_part(uploads: &ActiveUploads, part_path: &Path) {
    if let Ok(mut map) = uploads.lock() {
        map.retain(|_, v| v.part_path != part_path);
    }
}

pub(crate) fn handle_file_upload_chunk(root: &Path, payload: &[u8], uploads: &ActiveUploads) -> String {
    if payload.len() < 2 {
        return serde_json::json!({ "ok": false, "error": "Short chunk packet" }).to_string();
    }
    let meta_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if 2 + meta_len > payload.len() {
        return serde_json::json!({ "ok": false, "error": "Truncated chunk metadata" }).to_string();
    }
    let Ok(meta) = serde_json::from_slice::<UploadChunkMeta>(&payload[2..2 + meta_len]) else {
        return serde_json::json!({ "ok": false, "error": "Invalid chunk metadata JSON" }).to_string();
    };
    if meta.path.trim().is_empty() {
        return serde_json::json!({ "ok": false, "error": "Empty target path" }).to_string();
    }
    let target = match resolve_sandboxed(root, &meta.path) {
        Ok(t) => t,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    if let Some(parent) = target.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
        }
    }

    let part_path = PathBuf::from(format!("{}.ctdpart", target.to_string_lossy()));
    let chunk = &payload[2 + meta_len..];
    let end_offset = match meta.offset.checked_add(chunk.len() as u64) {
        Some(v) => v,
        None => return serde_json::json!({ "ok": false, "error": "Upload offset overflow" }).to_string(),
    };
    if meta.total_size > MAX_UPLOAD_FILE_BYTES
        || meta.offset > MAX_UPLOAD_FILE_BYTES
        || end_offset > MAX_UPLOAD_FILE_BYTES
    {
        return serde_json::json!({
            "ok": false,
            "error": "Upload exceeds 4 GiB file size safety limit"
        })
        .to_string();
    }
    let upload_key = if meta.upload_id.is_empty() {
        meta.path.clone()
    } else {
        meta.upload_id.clone()
    };

    // Fast path (v1.0.2 P1): keep an open BufWriter<File> + incremental Sha256 per active upload
    // so sequential chunks avoid per-chunk open/flush/close and full-file disk re-hash at EOF.
    let mut fast_result: Option<Result<(u64, Option<String>), String>> = None;
    if let Ok(mut map) = uploads.lock() {
        if meta.offset == 0 {
            if let Some(prev) = map.remove(&upload_key) {
                drop(prev.writer);
            }
            match std::fs::File::create(&part_path) {
                Ok(f) => {
                    map.insert(
                        upload_key.clone(),
                        ActiveUpload {
                            part_path: part_path.clone(),
                            writer: BufWriter::with_capacity(256 * 1024, f),
                            hasher: Sha256::new(),
                            next_offset: 0,
                        },
                    );
                }
                Err(e) => {
                    return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
                }
            }
        }

        let is_seq = map
            .get(&upload_key)
            .map(|a| a.part_path == part_path && a.next_offset == meta.offset)
            .unwrap_or(false);

        if is_seq {
            if let Some(active) = map.get_mut(&upload_key) {
                if !chunk.is_empty() {
                    if let Err(e) = active.writer.write_all(chunk) {
                        let p = active.part_path.clone();
                        map.remove(&upload_key);
                        let _ = std::fs::remove_file(&p);
                        return serde_json::json!({ "ok": false, "error": e.to_string() })
                            .to_string();
                    }
                    active.hasher.update(chunk);
                    active.next_offset += chunk.len() as u64;
                }
                let written = active.next_offset;
                if meta.eof {
                    if let Some(mut finished) = map.remove(&upload_key) {
                        if let Err(e) = finished.writer.flush() {
                            drop(finished.writer);
                            let _ = std::fs::remove_file(&finished.part_path);
                            return serde_json::json!({ "ok": false, "error": e.to_string() })
                                .to_string();
                        }
                        drop(finished.writer);
                        let sha = hex::encode(finished.hasher.finalize());
                        fast_result = Some(Ok((written, Some(sha))));
                    }
                } else {
                    fast_result = Some(Ok((written, None)));
                }
            }
        } else if let Some(mut stale) = map.remove(&upload_key) {
            let _ = stale.writer.flush();
            drop(stale.writer);
        }
    }

    let (total_bytes, actual_sha) = match fast_result {
        Some(Ok((written, None))) => {
            return serde_json::json!({
                "ok": true,
                "done": false,
                "written": written
            })
            .to_string();
        }
        Some(Ok((written, Some(sha)))) => (written, sha),
        Some(Err(e)) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
        None => {
            // Fallback path for non-sequential offsets (backward-compatible)
            let file_res = if meta.offset == 0 {
                std::fs::File::create(&part_path)
            } else {
                std::fs::OpenOptions::new().write(true).open(&part_path)
            };
            let mut f = match file_res {
                Ok(f) => f,
                Err(e) => {
                    return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
                }
            };
            if meta.offset > 0 {
                let existing_len = f.metadata().map(|m| m.len()).unwrap_or(0);
                if meta.offset > existing_len {
                    return serde_json::json!({
                        "ok": false,
                        "error": "Non-contiguous sparse upload offset rejected"
                    })
                    .to_string();
                }
                if let Err(e) = f.seek(SeekFrom::Start(meta.offset)) {
                    return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
                }
            }
            if !chunk.is_empty() {
                if let Err(e) = f.write_all(chunk) {
                    return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
                }
            }
            let _ = f.flush();
            drop(f);

            let written = meta.offset + chunk.len() as u64;
            if !meta.eof {
                return serde_json::json!({
                    "ok": true,
                    "done": false,
                    "written": written
                })
                .to_string();
            }

            let Ok(mut rf) = std::fs::File::open(&part_path) else {
                return serde_json::json!({ "ok": false, "error": "Failed to reopen part file" })
                    .to_string();
            };
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total_bytes = 0u64;
            loop {
                match rf.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        total_bytes += n as u64;
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&part_path);
                        return serde_json::json!({ "ok": false, "error": e.to_string() })
                            .to_string();
                    }
                }
            }
            drop(rf);
            (total_bytes, hex::encode(hasher.finalize()))
        }
    };

    if let Some(expected) = &meta.expected_sha256 {
        if !expected.is_empty() && !expected.eq_ignore_ascii_case(&actual_sha) {
            let _ = std::fs::remove_file(&part_path);
            return serde_json::json!({
                "ok": false,
                "error": format!("SHA-256 mismatch (expected {expected}, got {actual_sha})")
            })
            .to_string();
        }
    }

    if target.exists() {
        let _ = std::fs::remove_file(&target);
    }
    if let Err(e) = std::fs::rename(&part_path, &target) {
        return serde_json::json!({ "ok": false, "error": e.to_string() }).to_string();
    }

    serde_json::json!({
        "ok": true,
        "done": true,
        "path": meta.path,
        "bytes": total_bytes,
        "sha256": actual_sha
    })
    .to_string()
}

pub(crate) fn handle_file_download(root: &Path, rel: &str) -> Vec<u8> {
    let fail = |msg: &str| {
        let mut resp = vec![0u8; 67 + msg.len()];
        resp[65..67].copy_from_slice(&(msg.len() as u16).to_le_bytes());
        resp[67..].copy_from_slice(msg.as_bytes());
        resp
    };
    let target = match resolve_sandboxed(root, rel) {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    let Ok(data) = std::fs::read(&target) else {
        return fail("File not found");
    };
    let sha = hex::encode(Sha256::digest(&data));
    let mut resp = Vec::with_capacity(67 + data.len());
    resp.push(1);
    resp.extend_from_slice(sha.as_bytes());
    resp.extend_from_slice(&0u16.to_le_bytes());
    resp.extend_from_slice(&data);
    resp
}

pub(crate) fn encode_download_chunk_err(msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + msg.len());
    out.push(0u8);
    out.extend_from_slice(msg.as_bytes());
    out
}

pub(crate) struct CachedDownload {
    path: PathBuf,
    file: std::fs::File,
    total_size: u64,
    pos: u64,
}

pub(crate) type ActiveDownload = Arc<std::sync::Mutex<Option<CachedDownload>>>;

pub(crate) fn handle_file_download_chunk(
    root: &Path,
    payload: &[u8],
    dl_cache: &ActiveDownload,
) -> Vec<u8> {
    let Ok(req) = serde_json::from_slice::<DownloadChunkReq>(payload) else {
        return encode_download_chunk_err("Invalid download request JSON");
    };
    let target = match resolve_sandboxed(root, &req.path) {
        Ok(t) => t,
        Err(e) => return encode_download_chunk_err(&e),
    };
    let max_bytes = (req.max_bytes as usize).clamp(4096, FILE_CHUNK_SIZE * 4);

    let mut guard = match dl_cache.lock() {
        Ok(g) => g,
        Err(_) => return encode_download_chunk_err("Download cache lock poisoned"),
    };

    let reuse = guard
        .as_ref()
        .map(|c| c.path == target && req.offset > 0)
        .unwrap_or(false);
    if !reuse {
        *guard = None;
        let Ok(meta) = std::fs::metadata(&target) else {
            return encode_download_chunk_err("File not found");
        };
        if meta.is_dir() {
            return encode_download_chunk_err("Cannot download a directory");
        }
        let f = match std::fs::File::open(&target) {
            Ok(f) => f,
            Err(e) => return encode_download_chunk_err(&e.to_string()),
        };
        *guard = Some(CachedDownload {
            path: target,
            file: f,
            total_size: meta.len(),
            pos: 0,
        });
    }

    let cached = guard.as_mut().unwrap();
    let total_size = cached.total_size;
    if req.offset < total_size && cached.pos != req.offset {
        if let Err(e) = cached.file.seek(SeekFrom::Start(req.offset)) {
            *guard = None;
            return encode_download_chunk_err(&e.to_string());
        }
        cached.pos = req.offset;
    }

    let to_read = if req.offset >= total_size {
        0
    } else {
        ((total_size - req.offset) as usize).min(max_bytes)
    };
    let mut chunk = vec![0u8; to_read];
    if to_read > 0 {
        if let Err(e) = cached.file.read_exact(&mut chunk) {
            *guard = None;
            return encode_download_chunk_err(&e.to_string());
        }
        cached.pos += chunk.len() as u64;
    }
    let eof = if req.offset + (chunk.len() as u64) >= total_size {
        1u8
    } else {
        0u8
    };
    if eof == 1 {
        *guard = None;
    }
    drop(guard);

    let digest = Sha256::digest(&chunk);

    let mut out = Vec::with_capacity(50 + chunk.len());
    out.push(1u8);
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&req.offset.to_le_bytes());
    out.push(eof);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&chunk);
    out
}

pub(crate) fn handle_file_action(
    root: &Path,
    payload: &[u8],
    is_view_only: bool,
    uploads: &ActiveUploads,
    temp_zips: &TempZips,
) -> String {
    let Ok(act) = serde_json::from_slice::<FileActionPayload>(payload) else {
        return serde_json::json!({ "ok": false, "error": "Invalid file action JSON" }).to_string();
    };
    let clean_rel = act.path.trim().trim_matches(['/', '\\']);
    if clean_rel.is_empty() || clean_rel == "." {
        return serde_json::json!({ "ok": false, "error": "Target relative path cannot be empty" })
            .to_string();
    }
    let is_temp_zip_cleanup = act.action == "delete" && clean_rel.starts_with(".ctdtemp_") && clean_rel.ends_with(".zip");
    if is_view_only && act.action != "packDirZip" && !is_temp_zip_cleanup {
        return serde_json::json!({ "ok": false, "error": "只读观看模式禁止修改或删除远端文件" })
            .to_string();
    }
    let target = match resolve_sandboxed(root, clean_rel) {
        Ok(t) => t,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    if target == root {
        return serde_json::json!({ "ok": false, "error": "Cannot modify sandbox root directory" })
            .to_string();
    }

    match act.action.as_str() {
        "packDirZip" => {
            if !target.is_dir() {
                return serde_json::json!({ "ok": false, "error": "Target is not a directory" })
                    .to_string();
            }
            let temp_name = format!(".ctdtemp_{:08x}.zip", rand::random::<u32>());
            let zip_dest = root.join(&temp_name);
            let folder_name = target
                .file_name()
                .map(|n| format!("{}.zip", n.to_string_lossy()))
                .unwrap_or_else(|| "folder.zip".to_string());
            match crate::zip_util::pack_directory_store_zip(&target, &zip_dest) {
                Ok(bytes) => {
                    if let Ok(mut tz) = temp_zips.lock() {
                        tz.push(zip_dest);
                    }
                    serde_json::json!({
                        "ok": true,
                        "action": "packDirZip",
                        "zipRelPath": temp_name,
                        "zipName": folder_name,
                        "bytes": bytes
                    })
                    .to_string()
                }
                Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
            }
        }
        "mkdir" => match std::fs::create_dir_all(&target) {
            Ok(_) => serde_json::json!({ "ok": true, "action": "mkdir", "path": clean_rel }).to_string(),
            Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
        },
        "delete" => {
            if !target.exists() {
                return serde_json::json!({ "ok": false, "error": "Target does not exist" }).to_string();
            }
            let res = if target.is_dir() {
                std::fs::remove_dir_all(&target)
            } else {
                std::fs::remove_file(&target)
            };
            match res {
                Ok(_) => {
                    if is_temp_zip_cleanup {
                        if let Ok(mut tz) = temp_zips.lock() {
                            tz.retain(|p| p != &target);
                        }
                    }
                    serde_json::json!({ "ok": true, "action": "delete", "path": clean_rel }).to_string()
                }
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            }
        }
        "rename" => {
            let new_name = act.new_name.unwrap_or_default().trim().to_string();
            let mut comps = Path::new(&new_name).components();
            let valid_single = matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
            if !valid_single {
                return serde_json::json!({ "ok": false, "error": "Invalid new file/folder name" }).to_string();
            }
            let Some(parent) = target.parent() else {
                return serde_json::json!({ "ok": false, "error": "Invalid parent directory" }).to_string();
            };
            let dest = parent.join(&new_name);
            if dest.exists() {
                return serde_json::json!({ "ok": false, "error": "Target name already exists" }).to_string();
            }
            match std::fs::rename(&target, &dest) {
                Ok(_) => serde_json::json!({ "ok": true, "action": "rename", "newName": new_name }).to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            }
        }
        "cancelUpload" => {
            let part_path = PathBuf::from(format!("{}.ctdpart", target.to_string_lossy()));
            drop_active_upload_by_part(uploads, &part_path);
            let _ = std::fs::remove_file(&part_path);
            serde_json::json!({ "ok": true, "action": "cancelUpload" }).to_string()
        }
        other => serde_json::json!({ "ok": false, "error": format!("Unknown file action: {other}") }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_path_blocks_traversal() {
        let root = std::env::temp_dir().join(format!("ctd_sbx_test_{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&root).unwrap();
        assert!(resolve_sandboxed(&root, "../etc/passwd").is_err());
        assert!(resolve_sandboxed(&root, "sub/../../secret").is_err());
        let ok = resolve_sandboxed(&root, "/docs/report.txt").unwrap();
        assert!(ok.ends_with(Path::new("docs").join("report.txt")));
        #[cfg(unix)]
        {
            let link_path = root.join("escape_link");
            let _ = std::os::unix::fs::symlink("/etc", &link_path);
            assert!(resolve_sandboxed(&root, "escape_link/passwd").is_err());
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

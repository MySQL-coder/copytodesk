//! Pure-Rust zero-dependency streaming PKZIP (`STORE` + IEEE CRC-32 + UTF-8 EFS) directory archiver (v1.0.0 P7).
//! Allows downloading entire nested remote directories with constant ~64 KB RAM overhead and zero C dependencies.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024; // 512 MB safety cap
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const FLAG_UTF8: u16 = 0x0800;
const DOS_DATE_1980_01_01: u16 = 0x0021;

struct CentralDirRecord {
    name_bytes: Vec<u8>,
    crc32: u32,
    size: u32,
    local_hdr_offset: u32,
    is_dir: bool,
}

pub struct Crc32Hasher {
    state: u32,
}

impl Default for Crc32Hasher {
    fn default() -> Self {
        Self { state: 0xFFFF_FFFF }
    }
}

impl Crc32Hasher {
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            let mut x = (self.state ^ (b as u32)) & 0xFF;
            for _ in 0..8 {
                if (x & 1) != 0 {
                    x = (x >> 1) ^ 0xEDB8_8320;
                } else {
                    x >>= 1;
                }
            }
            self.state = (self.state >> 8) ^ x;
        }
    }

    pub fn finalize(&self) -> u32 {
        !self.state
    }
}

pub fn crc32_slice(data: &[u8]) -> u32 {
    let mut h = Crc32Hasher::default();
    h.update(data);
    h.finalize()
}

pub fn pack_directory_store_zip(src_dir: &Path, dst_zip: &Path) -> Result<u64, String> {
    if !src_dir.is_dir() {
        return Err("Target path is not a directory".into());
    }
    let root_folder_name = src_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "archive".to_string());

    let mut out = File::create(dst_zip).map_err(|e| e.to_string())?;
    let mut records: Vec<CentralDirRecord> = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut copy_buf = vec![0u8; 64 * 1024];

    if let Err(err) = walk_and_write(
        src_dir,
        &root_folder_name,
        &mut out,
        &mut records,
        &mut total_uncompressed,
        &mut copy_buf,
    ) {
        drop(out);
        let _ = std::fs::remove_file(dst_zip);
        return Err(err);
    }

    let cd_offset = out.stream_position().map_err(|e| e.to_string())?;
    if cd_offset > u32::MAX as u64 || records.len() > u16::MAX as usize {
        drop(out);
        let _ = std::fs::remove_file(dst_zip);
        return Err("Directory exceeds standard 32-bit ZIP bounds".into());
    }

    for rec in &records {
        let mut cd = Vec::with_capacity(46 + rec.name_bytes.len());
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // method STORE
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes()); // mod date
        cd.extend_from_slice(&rec.crc32.to_le_bytes());
        cd.extend_from_slice(&rec.size.to_le_bytes());
        cd.extend_from_slice(&rec.size.to_le_bytes());
        cd.extend_from_slice(&(rec.name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        let ext_attr: u32 = if rec.is_dir { 0x10 } else { 0 };
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&rec.local_hdr_offset.to_le_bytes());
        cd.extend_from_slice(&rec.name_bytes);
        out.write_all(&cd).map_err(|e| e.to_string())?;
    }

    let cd_end = out.stream_position().map_err(|e| e.to_string())?;
    let cd_size = (cd_end - cd_offset) as u32;
    let count = records.len() as u16;

    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd[8..10].copy_from_slice(&count.to_le_bytes());
    eocd[10..12].copy_from_slice(&count.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&(cd_offset as u32).to_le_bytes());
    out.write_all(&eocd).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;

    let final_bytes = out.stream_position().map_err(|e| e.to_string())?;
    Ok(final_bytes)
}

fn walk_and_write(
    dir: &Path,
    rel_prefix: &str,
    out: &mut File,
    records: &mut Vec<CentralDirRecord>,
    total_uncompressed: &mut u64,
    copy_buf: &mut [u8],
) -> Result<(), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
    let mut children: Vec<std::fs::DirEntry> = rd.flatten().collect();
    children.sort_by_key(|e| e.file_name());

    if children.is_empty() {
        write_dir_entry(&format!("{rel_prefix}/"), out, records)?;
        return Ok(());
    }

    for entry in children {
        if records.len() >= MAX_ARCHIVE_ENTRIES {
            return Err("Directory contains too many files (>10,000)".into());
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never follow symlinks outside sandbox
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".ctdpart") || name.starts_with(".ctdtemp_") {
            continue;
        }
        let clean_name = name.replace('\\', "_").replace('/', "_");
        let child_rel = format!("{rel_prefix}/{clean_name}");
        let child_path = entry.path();

        if ft.is_dir() {
            walk_and_write(
                &child_path,
                &child_rel,
                out,
                records,
                total_uncompressed,
                copy_buf,
            )?;
        } else if ft.is_file() {
            write_file_entry(
                &child_path,
                &child_rel,
                out,
                records,
                total_uncompressed,
                copy_buf,
            )?;
        }
    }
    Ok(())
}

fn write_dir_entry(
    dir_rel: &str,
    out: &mut File,
    records: &mut Vec<CentralDirRecord>,
) -> Result<(), String> {
    let offset = out.stream_position().map_err(|e| e.to_string())? as u32;
    let name_bytes = dir_rel.as_bytes().to_vec();
    let mut hdr = Vec::with_capacity(30 + name_bytes.len());
    hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    hdr.extend_from_slice(&20u16.to_le_bytes());
    hdr.extend_from_slice(&FLAG_UTF8.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes()); // crc
    hdr.extend_from_slice(&0u32.to_le_bytes()); // comp
    hdr.extend_from_slice(&0u32.to_le_bytes()); // uncomp
    hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&name_bytes);
    out.write_all(&hdr).map_err(|e| e.to_string())?;

    records.push(CentralDirRecord {
        name_bytes,
        crc32: 0,
        size: 0,
        local_hdr_offset: offset,
        is_dir: true,
    });
    Ok(())
}

fn write_file_entry(
    src_file: &Path,
    file_rel: &str,
    out: &mut File,
    records: &mut Vec<CentralDirRecord>,
    total_uncompressed: &mut u64,
    copy_buf: &mut [u8],
) -> Result<(), String> {
    let offset_u64 = out.stream_position().map_err(|e| e.to_string())?;
    if offset_u64 > u32::MAX as u64 {
        return Err("Archive exceeds 4GB".into());
    }
    let offset = offset_u64 as u32;
    let name_bytes = file_rel.as_bytes().to_vec();

    let mut hdr = Vec::with_capacity(30 + name_bytes.len());
    hdr.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    hdr.extend_from_slice(&20u16.to_le_bytes());
    hdr.extend_from_slice(&FLAG_UTF8.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes()); // placeholder crc32
    hdr.extend_from_slice(&0u32.to_le_bytes()); // placeholder comp_size
    hdr.extend_from_slice(&0u32.to_le_bytes()); // placeholder uncomp_size
    hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&name_bytes);
    out.write_all(&hdr).map_err(|e| e.to_string())?;

    let mut rf = File::open(src_file).map_err(|e| e.to_string())?;
    let mut crc_hasher = Crc32Hasher::default();
    let mut file_bytes = 0u64;
    loop {
        let n = rf.read(copy_buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        file_bytes += n as u64;
        *total_uncompressed += n as u64;
        if *total_uncompressed > MAX_ARCHIVE_BYTES {
            return Err("Directory exceeds 512 MB ZIP download cap".into());
        }
        crc_hasher.update(&copy_buf[..n]);
        out.write_all(&copy_buf[..n]).map_err(|e| e.to_string())?;
    }

    let crc = crc_hasher.finalize();
    let size_u32 = file_bytes as u32;
    let end_pos = out.stream_position().map_err(|e| e.to_string())?;

    // Backfill CRC-32 + compressed/uncompressed size in Local File Header (offset + 14)
    out.seek(SeekFrom::Start(offset_u64 + 14))
        .map_err(|e| e.to_string())?;
    let mut patch = [0u8; 12];
    patch[0..4].copy_from_slice(&crc.to_le_bytes());
    patch[4..8].copy_from_slice(&size_u32.to_le_bytes());
    patch[8..12].copy_from_slice(&size_u32.to_le_bytes());
    out.write_all(&patch).map_err(|e| e.to_string())?;
    out.seek(SeekFrom::Start(end_pos))
        .map_err(|e| e.to_string())?;

    records.push(CentralDirRecord {
        name_bytes,
        crc32: crc,
        size: size_u32,
        local_hdr_offset: offset,
        is_dir: false,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_standard_vector_and_zip_archive_structure() {
        assert_eq!(crc32_slice(b"123456789"), 0xCBF4_3926);

        let root = std::env::temp_dir().join(format!("ctd-zip-test-{}", rand::random::<u32>()));
        let sub = root.join("demo_folder").join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("hello.txt"), b"Hello CopyToDesk v1.0 ZIP!").unwrap();

        let zip_out = root.join("out.zip");
        let sz = pack_directory_store_zip(&root.join("demo_folder"), &zip_out).unwrap();
        assert!(sz > 60);
        let raw = std::fs::read(&zip_out).unwrap();
        assert_eq!(&raw[0..4], &0x0403_4b50u32.to_le_bytes());
        assert_eq!(&raw[raw.len() - 22..raw.len() - 18], &0x0605_4b50u32.to_le_bytes());
        let _ = std::fs::remove_dir_all(&root);
    }
}

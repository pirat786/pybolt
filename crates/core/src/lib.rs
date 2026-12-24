use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

pub mod bcj;
pub mod patch;

pub const MAGIC: &[u8; 8] = b"PYBOLT01";
pub const MAGIC_V2: &[u8; 8] = b"PYBOLT02";
pub const FOOTER_FIXED_SIZE: u64 = 8 + 8 + 8; // payload_len + manifest_len + magic
pub const MAX_MANIFEST_LEN: u64 = 16 * 1024 * 1024;
pub const MAX_ARCHIVE_PATH_LEN: usize = 64 * 1024;
pub const READY_MARKER: &str = ".pybolt_ready";
pub const LAST_USED_MARKER: &str = ".pybolt_last_used";
pub const LAYERS_MARKER: &str = ".pybolt_layers";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerDesc {
    pub name: String,
    pub id: String,
    /// Offset relative to the start of the overlay payload.
    pub offset: u64,
    pub len: u64,
    pub raw_size: u64,
    pub file_count: u64,
    #[serde(default)]
    pub is_app: bool,
    #[serde(default)]
    pub bcj_filtered: bool,
    #[serde(default = "default_true")]
    pub hot: bool,
    #[serde(default = "default_true")]
    pub embedded: bool,
    #[serde(default)]
    pub blake3_compressed: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub format_version: u32,
    pub app_name: String,
    pub bundle_id: String,
    pub entry_script: String,
    pub python_exe: String,
    pub python_gui_exe: Option<String>,
    #[serde(default)]
    pub python_dll: Option<String>,
    pub runtime_dir: String,
    pub app_dir: String,
    pub windowed: bool,
    #[serde(default)]
    pub use_subprocess: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub uac_admin: bool,
    #[serde(default)]
    pub stdlib_zip: bool,
    #[serde(default)]
    pub deps_zip: bool,
    #[serde(default)]
    pub onedir: bool,
    #[serde(default)]
    pub frozen_shim: bool,
    #[serde(default)]
    pub crash_log: bool,
    #[serde(default = "default_true")]
    pub persist_cache: bool,
    #[serde(default)]
    pub layers: Vec<LayerDesc>,
    #[serde(default)]
    pub dedup_links: Vec<(String, String)>,
    #[serde(default)]
    pub async_cold_layers: bool,
    #[serde(default)]
    pub layer_sources: Vec<String>,
    #[serde(default)]
    pub patch_pubkey: Option<String>,
    #[serde(default)]
    pub patch_epoch: u64,
    pub file_count: u64,
    pub raw_size: u64,
    pub compressed_size: u64,
    pub zstd_level: i32,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct FooterInfo {
    pub payload_offset: u64,
    pub payload_len: u64,
    pub manifest: BundleManifest,
}

fn try_read_footer_at(file: &mut File, end_pos: u64) -> io::Result<Option<FooterInfo>> {
    if end_pos < FOOTER_FIXED_SIZE {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(end_pos - FOOTER_FIXED_SIZE))?;
    let mut tail = [0u8; FOOTER_FIXED_SIZE as usize];
    file.read_exact(&mut tail)?;

    let magic = &tail[16..24];
    if magic != MAGIC && magic != MAGIC_V2 {
        return Ok(None);
    }

    let payload_len = u64::from_le_bytes(tail[0..8].try_into().unwrap());
    let manifest_len = u64::from_le_bytes(tail[8..16].try_into().unwrap());

    if manifest_len > MAX_MANIFEST_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PyBolt manifest exceeds maximum allowed size",
        ));
    }

    let total_overlay = payload_len
        .checked_add(manifest_len)
        .and_then(|v| v.checked_add(FOOTER_FIXED_SIZE))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "overlay size overflow"))?;

    if total_overlay > end_pos {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted PyBolt overlay bounds",
        ));
    }

    let manifest_offset = end_pos - FOOTER_FIXED_SIZE - manifest_len;
    let payload_offset = manifest_offset - payload_len;

    file.seek(SeekFrom::Start(manifest_offset))?;
    let mut manifest_bytes = vec![0u8; manifest_len as usize];
    file.read_exact(&mut manifest_bytes)?;

    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    Ok(Some(FooterInfo {
        payload_offset,
        payload_len,
        manifest,
    }))
}

fn find_authenticode_cert_offset(file: &mut File, file_len: u64) -> Option<u64> {
    if file_len < 0x120 {
        return None;
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?) as u64;
    if pe_off.checked_add(26)? > file_len {
        return None;
    }
    file.seek(SeekFrom::Start(pe_off)).ok()?;
    let mut coff_magic = [0u8; 26];
    file.read_exact(&mut coff_magic).ok()?;
    if &coff_magic[0..4] != b"PE\0\0" {
        return None;
    }
    let opt_size = u16::from_le_bytes(coff_magic[20..22].try_into().ok()?) as u64;
    let magic = u16::from_le_bytes(coff_magic[24..26].try_into().ok()?);
    let (rva_count_rel, cert_rel) = match magic {
        0x10B => (92u64, 128u64),  // PE32
        0x20B => (108u64, 144u64), // PE32+
        _ => return None,
    };
    if opt_size < cert_rel + 8 {
        return None;
    }
    let opt_start = pe_off.checked_add(24)?;
    if opt_start.checked_add(cert_rel + 8)? > file_len {
        return None;
    }
    let mut buf4 = [0u8; 4];
    file.seek(SeekFrom::Start(opt_start + rva_count_rel)).ok()?;
    file.read_exact(&mut buf4).ok()?;
    let num_rvas = u32::from_le_bytes(buf4);
    if num_rvas <= 4 {
        return None;
    }
    let mut cert_dir = [0u8; 8];
    file.seek(SeekFrom::Start(opt_start + cert_rel)).ok()?;
    file.read_exact(&mut cert_dir).ok()?;
    let cert_offset = u32::from_le_bytes(cert_dir[0..4].try_into().ok()?) as u64;
    let cert_size = u32::from_le_bytes(cert_dir[4..8].try_into().ok()?) as u64;
    if cert_offset > FOOTER_FIXED_SIZE && cert_size > 0 && cert_offset.checked_add(cert_size)? <= file_len {
        Some(cert_offset)
    } else {
        None
    }
}

/// Reads the trailing PyBolt footer from a bundled executable (supporting Authenticode trailing signatures).
/// Returns `Ok(None)` if the file does not contain a PyBolt overlay.
pub fn read_footer(file: &mut File) -> io::Result<Option<FooterInfo>> {
    let file_len = file.metadata()?.len();
    if let Some(info) = try_read_footer_at(file, file_len)? {
        return Ok(Some(info));
    }
    if let Some(cert_offset) = find_authenticode_cert_offset(file, file_len) {
        if let Some(info) = try_read_footer_at(file, cert_offset)? {
            return Ok(Some(info));
        }
        // Authenticode pads pre-certificate data with 1..=7 zero bytes to 8-byte align WIN_CERTIFICATE.
        let max_pad = 7u64.min(cert_offset.saturating_sub(FOOTER_FIXED_SIZE));
        for pad in 1..=max_pad {
            let probe_pos = cert_offset - pad;
            file.seek(SeekFrom::Start(probe_pos))?;
            let mut b = [0u8; 1];
            file.read_exact(&mut b)?;
            if b[0] != 0 {
                break;
            }
            if let Some(info) = try_read_footer_at(file, probe_pos)? {
                return Ok(Some(info));
            }
        }
    }
    Ok(None)
}

/// Writes the fixed trailing footer after the compressed payload.
pub fn write_footer(
    out: &mut File,
    payload_len: u64,
    manifest: &BundleManifest,
) -> io::Result<()> {
    let manifest_bytes = serde_json::to_vec(manifest)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let manifest_len = manifest_bytes.len() as u64;

    out.write_all(&manifest_bytes)?;
    out.write_all(&payload_len.to_le_bytes())?;
    out.write_all(&manifest_len.to_le_bytes())?;
    let magic = if manifest.layers.is_empty() {
        MAGIC
    } else {
        MAGIC_V2
    };
    out.write_all(magic)?;
    Ok(())
}

/// Validates that a manifest identifier (e.g. `bundle_id`, `layer.id`) is a safe single-component ASCII ID.
pub fn validate_safe_id(id: &str) -> io::Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsafe manifest identifier rejected: {id}"),
        ));
    }
    Ok(())
}

/// Writes a single file entry into the uncompressed PyBolt archive stream.
/// Format: [path_len: u32 LE][path_utf8][data_len: u64 LE][data_bytes]
pub fn write_archive_entry<W: Write + ?Sized>(
    writer: &mut W,
    rel_path: &str,
    data: &[u8],
) -> io::Result<()> {
    let owned;
    let normalized = if rel_path.contains('\\') {
        owned = rel_path.replace('\\', "/");
        owned.as_str()
    } else {
        rel_path
    };
    let path_bytes = normalized.as_bytes();
    let path_len = u32::try_from(path_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "archive path too long"))?;

    writer.write_all(&path_len.to_le_bytes())?;
    writer.write_all(path_bytes)?;
    writer.write_all(&(data.len() as u64).to_le_bytes())?;
    writer.write_all(data)?;
    Ok(())
}

/// Streams a file directly from disk into the PyBolt archive stream using a reusable buffer.
pub fn write_archive_entry_from_file<W: Write + ?Sized>(
    writer: &mut W,
    rel_path: &str,
    src_path: &Path,
    size: u64,
    copy_buf: &mut [u8],
) -> io::Result<()> {
    let owned;
    let normalized = if rel_path.contains('\\') {
        owned = rel_path.replace('\\', "/");
        owned.as_str()
    } else {
        rel_path
    };
    let path_bytes = normalized.as_bytes();
    let path_len = u32::try_from(path_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "archive path too long"))?;

    writer.write_all(&path_len.to_le_bytes())?;
    writer.write_all(path_bytes)?;
    writer.write_all(&size.to_le_bytes())?;

    let mut f = File::open(src_path)?;
    let mut remaining = size;
    while remaining > 0 {
        let to_read = remaining.min(copy_buf.len() as u64) as usize;
        let n = f.read(&mut copy_buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("file shrank while archiving: {}", src_path.display()),
            ));
        }
        writer.write_all(&copy_buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Rejects absolute paths and `..` components to prevent zip-slip path traversal.
pub fn safe_join(base: &Path, rel_path: &str) -> io::Result<PathBuf> {
    let candidate = Path::new(rel_path);
    let mut result = base.to_path_buf();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsafe archive path rejected: {rel_path}"),
                ));
            }
        }
    }
    Ok(result)
}

/// Streams and decompresses a zstd-compressed PyBolt archive into `dest_dir`.
pub fn extract_archive(
    file: &mut File,
    payload_offset: u64,
    payload_len: u64,
    dest_dir: &Path,
) -> io::Result<u64> {
    extract_archive_with_options(file, payload_offset, payload_len, dest_dir, false)
}

fn is_bcj_candidate_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".dll")
        || lower.ends_with(".pyd")
        || lower.ends_with(".so")
        || lower.contains(".so.")
}

/// Streams and decompresses a zstd-compressed PyBolt archive into `dest_dir`,
/// supporting LDM windows up to 128 MB and optional section-aware BCJ inversion.
pub fn extract_archive_with_options(
    file: &mut File,
    payload_offset: u64,
    payload_len: u64,
    dest_dir: &Path,
    bcj_filtered: bool,
) -> io::Result<u64> {
    use std::collections::HashSet;

    file.seek(SeekFrom::Start(payload_offset))?;
    let limited = file.take(payload_len);
    let buffered_in = io::BufReader::with_capacity(512 * 1024, limited);
    let mut decoder = zstd::stream::read::Decoder::new(buffered_in)?;
    let _ = decoder.window_log_max(27);

    let mut extracted_files = 0u64;
    let mut buf_u32 = [0u8; 4];
    let mut buf_u64 = [0u8; 8];
    let mut path_bytes = Vec::with_capacity(256);
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut created_dirs: HashSet<PathBuf> = HashSet::with_capacity(512);
    const MAX_BCJ_IN_MEM: u64 = 128 * 1024 * 1024;

    loop {
        match decoder.read_exact(&mut buf_u32) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err),
        }

        let path_len = u32::from_le_bytes(buf_u32) as usize;
        if path_len > MAX_ARCHIVE_PATH_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive path exceeds maximum allowed length",
            ));
        }
        path_bytes.resize(path_len, 0);
        decoder.read_exact(&mut path_bytes)?;
        let rel_path = std::str::from_utf8(&path_bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        decoder.read_exact(&mut buf_u64)?;
        let mut remaining = u64::from_le_bytes(buf_u64);

        let target_path = safe_join(dest_dir, rel_path)?;
        if let Some(parent) = target_path.parent() {
            if !created_dirs.contains(parent) {
                fs::create_dir_all(parent)?;
                created_dirs.insert(parent.to_path_buf());
            }
        }

        let mut out_file = File::create(&target_path)?;
        if bcj_filtered && remaining <= MAX_BCJ_IN_MEM && is_bcj_candidate_path(rel_path) {
            let mut bin_buf = vec![0u8; remaining as usize];
            decoder.read_exact(&mut bin_buf).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("truncated archive entry: {rel_path}"),
                    )
                } else {
                    e
                }
            })?;
            bcj::apply_bcj_sections(&mut bin_buf, false);
            out_file.write_all(&bin_buf)?;
        } else {
            while remaining > 0 {
                let to_read = remaining.min(copy_buf.len() as u64) as usize;
                let read_n = decoder.read(&mut copy_buf[..to_read])?;
                if read_n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("truncated archive entry: {rel_path}"),
                    ));
                }
                out_file.write_all(&copy_buf[..read_n])?;
                remaining -= read_n as u64;
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let lower = rel_path.to_ascii_lowercase();
            let is_exec = lower.starts_with("runtime/bin/")
                || lower.ends_with(".so")
                || lower.contains(".so.")
                || lower.ends_with(".dylib")
                || lower == "runtime/python"
                || lower == "runtime/python3";
            if is_exec {
                if let Ok(meta) = fs::metadata(&target_path) {
                    let mut perms = meta.permissions();
                    perms.set_mode(perms.mode() | 0o755);
                    let _ = fs::set_permissions(&target_path, perms);
                }
            }
        }

        extracted_files += 1;
    }

    Ok(extracted_files)
}

/// Returns the default PyBolt cache root directory.
pub fn cache_root_dir() -> PathBuf {
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("pybolt").join("cache");
    }
    if let Some(xdg_cache) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(xdg_cache).join("pybolt").join("cache");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cache").join("pybolt").join("cache");
    }
    std::env::temp_dir().join("pybolt").join("cache")
}

/// Returns the shared content-addressed layers directory.
pub fn layers_root_dir() -> PathBuf {
    cache_root_dir()
        .parent()
        .map(|p| p.join("layers"))
        .unwrap_or_else(|| cache_root_dir().join("layers"))
}

/// Returns the global developer build cache directory (keeps project folders clean).
pub fn build_cache_root_dir() -> PathBuf {
    cache_root_dir()
        .parent()
        .map(|p| p.join("build-cache"))
        .unwrap_or_else(|| cache_root_dir().join("build-cache"))
}

fn copy_or_hardlink_file(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::hard_link(src, dst) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(dst);
            if fs::hard_link(src, dst).is_ok() {
                return Ok(());
            }
        }
        Err(_) => {}
    }
    fs::copy(src, dst)?;
    Ok(())
}

/// Recursively links (NTFS hardlink on same volume, copy fallback) a layer directory into `dest_dir`.
pub fn link_or_copy_dir(src_dir: &Path, dest_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dest_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == READY_MARKER || name == LAST_USED_MARKER {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dest_dir.join(name);
        if entry.file_type()?.is_dir() {
            link_or_copy_dir(&src_path, &dst_path)?;
        } else {
            copy_or_hardlink_file(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Materializes deduplicated files via hardlinks (or copy fallback) inside `dest_dir`.
pub fn apply_dedup_links(dest_dir: &Path, dedup_links: &[(String, String)]) -> io::Result<()> {
    for (dup_rel, canonical_rel) in dedup_links {
        let src = safe_join(dest_dir, canonical_rel)?;
        if !src.is_file() {
            continue;
        }
        let dst = safe_join(dest_dir, dup_rel)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_or_hardlink_file(&src, &dst)?;
    }
    Ok(())
}

/// Computes the 64-hex BLAKE3 digest of a file on disk.
pub fn blake3_file_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn fetch_external_layer_zst(
    layer: &LayerDesc,
    layer_sources: &[String],
    dest_zst: &Path,
) -> io::Result<()> {
    let filename = format!("{}.zst", layer.id);
    for src in layer_sources {
        let trimmed = src.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let url = format!("{}/{}", trimmed.trim_end_matches('/'), filename);
            let status = std::process::Command::new("curl")
                .args(["-fsSL", &url, "-o"])
                .arg(dest_zst)
                .status();
            if let Ok(st) = status {
                if st.success() && dest_zst.is_file() {
                    if let Some(ref expected_hex) = layer.blake3_compressed {
                        let actual = blake3_file_hex(dest_zst)?;
                        if actual.eq_ignore_ascii_case(expected_hex) {
                            return Ok(());
                        }
                        let _ = fs::remove_file(dest_zst);
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "BLAKE3 mismatch for external layer {} ({})",
                                layer.name, layer.id
                            ),
                        ));
                    }
                    return Ok(());
                }
            }
            let _ = fs::remove_file(dest_zst);
            continue;
        }

        let local_base = if let Some(rest) = trimmed.strip_prefix("file://") {
            PathBuf::from(rest)
        } else {
            PathBuf::from(trimmed)
        };
        let candidate = local_base.join(&filename);
        if candidate.is_file() {
            if let Some(ref expected_hex) = layer.blake3_compressed {
                let actual = blake3_file_hex(&candidate)?;
                if !actual.eq_ignore_ascii_case(expected_hex) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "BLAKE3 mismatch for external layer {} ({})",
                            layer.name, layer.id
                        ),
                    ));
                }
            }
            fs::copy(&candidate, dest_zst)?;
            return Ok(());
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "Missing external layer '{}' ({}). Run `pybolt cache import <layers_dir>` or connect to a configured layer store.",
            layer.name, layer.id
        ),
    ))
}

/// Extracts a single `LayerDesc` into `layers_root/<layer.id>/` (if not already ready)
/// and hardlinks its files into `bundle_cache_dir`.
pub fn extract_and_link_single_layer(
    exe_path: &Path,
    payload_offset: u64,
    layer: &LayerDesc,
    layers_root: &Path,
    bundle_cache_dir: &Path,
    layer_sources: &[String],
) -> io::Result<bool> {
    validate_safe_id(&layer.id)?;
    fs::create_dir_all(layers_root)?;
    let target_dir = layers_root.join(&layer.id);
    let marker = target_dir.join(READY_MARKER);
    let ready = fs::read_to_string(&marker)
        .map(|c| c.trim() == layer.id)
        .unwrap_or(false);

    if !ready {
        let pid = std::process::id();
        let staging_dir = layers_root.join(format!("{}.tmp.{pid}", layer.id));
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir)?;

        let extract_res = if layer.embedded {
            let layer_offset = payload_offset
                .checked_add(layer.offset)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "layer offset overflow"))?;
            let mut f = File::open(exe_path)?;
            extract_archive_with_options(&mut f, layer_offset, layer.len, &staging_dir, layer.bcj_filtered)
        } else {
            let tmp_zst = layers_root.join(format!("{}.zst.tmp.{pid}", layer.id));
            if let Err(err) = fetch_external_layer_zst(layer, layer_sources, &tmp_zst) {
                let _ = fs::remove_file(&tmp_zst);
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
            let zst_len = fs::metadata(&tmp_zst)?.len();
            let mut zf = File::open(&tmp_zst)?;
            let res = extract_archive_with_options(&mut zf, 0, zst_len, &staging_dir, layer.bcj_filtered);
            drop(zf);
            let _ = fs::remove_file(&tmp_zst);
            res
        };

        if let Err(err) = extract_res {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
        fs::write(staging_dir.join(READY_MARKER), &layer.id)?;
        if let Err(rename_err) = fs::rename(&staging_dir, &target_dir) {
            let now_ready = fs::read_to_string(target_dir.join(READY_MARKER))
                .map(|c| c.trim() == layer.id)
                .unwrap_or(false);
            if !now_ready {
                let _ = fs::remove_dir_all(&target_dir);
                if fs::rename(&staging_dir, &target_dir).is_err() {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(rename_err);
                }
            } else {
                let _ = fs::remove_dir_all(&staging_dir);
            }
        }
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());
    let _ = fs::write(target_dir.join(LAST_USED_MARKER), now_secs);
    link_or_copy_dir(&target_dir, bundle_cache_dir)?;
    Ok(!ready)
}

/// Extracts all missing `PYBOLT02` layers in parallel using `std::thread::scope`
/// into `layers_root/<layer.id>/`, then links them into `bundle_cache_dir`.
pub fn extract_and_link_layers(
    exe_path: &Path,
    payload_offset: u64,
    layers: &[LayerDesc],
    layers_root: &Path,
    bundle_cache_dir: &Path,
) -> io::Result<usize> {
    extract_and_link_layers_with_sources(
        exe_path,
        payload_offset,
        layers,
        layers_root,
        bundle_cache_dir,
        &[],
    )
}

/// Extracts all missing `PYBOLT02` layers (including external thin layers via `layer_sources`)
/// in parallel into `layers_root/<layer.id>/`, then links them into `bundle_cache_dir`.
pub fn extract_and_link_layers_with_sources(
    exe_path: &Path,
    payload_offset: u64,
    layers: &[LayerDesc],
    layers_root: &Path,
    bundle_cache_dir: &Path,
    layer_sources: &[String],
) -> io::Result<usize> {
    fs::create_dir_all(layers_root)?;

    let mut seen_missing = std::collections::HashSet::new();
    let mut missing: Vec<&LayerDesc> = Vec::new();
    for layer in layers {
        validate_safe_id(&layer.id)?;
        let marker = layers_root.join(&layer.id).join(READY_MARKER);
        let ready = fs::read_to_string(marker)
            .map(|c| c.trim() == layer.id)
            .unwrap_or(false);
        if !ready && seen_missing.insert(layer.id.as_str()) {
            missing.push(layer);
        }
    }

    let extracted_count = missing.len();
    if !missing.is_empty() {
        let pid = std::process::id();
        std::thread::scope(|scope| -> io::Result<()> {
            let mut handles = Vec::with_capacity(missing.len());
            for layer in &missing {
                let exe_path = exe_path.to_path_buf();
                let target_dir = layers_root.join(&layer.id);
                let staging_dir = layers_root.join(format!("{}.tmp.{pid}", layer.id));
                let layer_offset = payload_offset
                    .checked_add(layer.offset)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "layer offset overflow"))?;
                let layer_len = layer.len;
                let layer_id = layer.id.clone();
                let bcj_filtered = layer.bcj_filtered;
                let embedded = layer.embedded;
                let layer_clone = (*layer).clone();

                handles.push(scope.spawn(move || -> io::Result<()> {
                    if staging_dir.exists() {
                        let _ = fs::remove_dir_all(&staging_dir);
                    }
                    fs::create_dir_all(&staging_dir)?;
                    let extract_res = if embedded {
                        let mut f = File::open(&exe_path)?;
                        extract_archive_with_options(
                            &mut f,
                            layer_offset,
                            layer_len,
                            &staging_dir,
                            bcj_filtered,
                        )
                    } else {
                        let tmp_zst = layers_root.join(format!("{}.zst.tmp.{pid}", layer_id));
                        if let Err(err) =
                            fetch_external_layer_zst(&layer_clone, layer_sources, &tmp_zst)
                        {
                            let _ = fs::remove_file(&tmp_zst);
                            let _ = fs::remove_dir_all(&staging_dir);
                            return Err(err);
                        }
                        let zst_len = fs::metadata(&tmp_zst)?.len();
                        let mut zf = File::open(&tmp_zst)?;
                        let res = extract_archive_with_options(
                            &mut zf,
                            0,
                            zst_len,
                            &staging_dir,
                            bcj_filtered,
                        );
                        drop(zf);
                        let _ = fs::remove_file(&tmp_zst);
                        res
                    };
                    if let Err(err) = extract_res {
                        let _ = fs::remove_dir_all(&staging_dir);
                        return Err(err);
                    }
                    fs::write(staging_dir.join(READY_MARKER), &layer_id)?;
                    if let Err(rename_err) = fs::rename(&staging_dir, &target_dir) {
                        let ready = fs::read_to_string(target_dir.join(READY_MARKER))
                            .map(|c| c.trim() == layer_id)
                            .unwrap_or(false);
                        if !ready {
                            let _ = fs::remove_dir_all(&target_dir);
                            if fs::rename(&staging_dir, &target_dir).is_err() {
                                let _ = fs::remove_dir_all(&staging_dir);
                                return Err(rename_err);
                            }
                        } else {
                            let _ = fs::remove_dir_all(&staging_dir);
                        }
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| io::Error::other("layer worker panicked"))??;
            }
            Ok(())
        })?;
    }

    // Touch last_used on every referenced layer and assemble bundle view via hardlinks in parallel.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string());

    std::thread::scope(|scope| -> io::Result<()> {
        let mut handles = Vec::with_capacity(layers.len());
        for layer in layers {
            let layer_dir = layers_root.join(&layer.id);
            let now_ref = &now_secs;
            handles.push(scope.spawn(move || -> io::Result<()> {
                let _ = fs::write(layer_dir.join(LAST_USED_MARKER), now_ref);
                link_or_copy_dir(&layer_dir, bundle_cache_dir)
            }));
        }
        for h in handles {
            h.join()
                .map_err(|_| io::Error::other("layer link worker panicked"))??;
        }
        Ok(())
    })?;

    Ok(extracted_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_join_allows_normal_paths() {
        let base = Path::new("cache_root");
        let joined = safe_join(base, "runtime/Lib/os.py").unwrap();
        assert_eq!(joined, PathBuf::from("cache_root").join("runtime").join("Lib").join("os.py"));
    }

    #[test]
    fn safe_join_rejects_traversal_and_absolute() {
        let base = Path::new("cache_root");
        assert!(safe_join(base, "../evil.exe").is_err());
        assert!(safe_join(base, "app/../../evil.exe").is_err());
        assert!(safe_join(base, "/etc/passwd").is_err());
    }

    #[test]
    fn footer_round_trip() {
        let tmp_path = std::env::temp_dir().join("pybolt_core_footer_test.bin");
        let mut f = File::create(&tmp_path).unwrap();
        f.write_all(b"STUBDATA").unwrap();
        let payload = b"PAYLOAD";
        f.write_all(payload).unwrap();

        let manifest = BundleManifest {
            format_version: 2,
            app_name: "TestApp".to_string(),
            bundle_id: "deadbeef01020304".to_string(),
            entry_script: "main.py".to_string(),
            python_exe: "python.exe".to_string(),
            python_gui_exe: None,
            python_dll: Some("python313.dll".to_string()),
            runtime_dir: "runtime".to_string(),
            app_dir: "app".to_string(),
            windowed: false,
            use_subprocess: false,
            version: Some("1.2.3.4".to_string()),
            uac_admin: false,
            stdlib_zip: true,
            deps_zip: false,
            onedir: false,
            frozen_shim: true,
            crash_log: false,
            persist_cache: true,
            layers: Vec::new(),
            dedup_links: Vec::new(),
            async_cold_layers: false,
            layer_sources: Vec::new(),
            patch_pubkey: None,
            patch_epoch: 0,
            file_count: 1,
            raw_size: 10,
            compressed_size: payload.len() as u64,
            zstd_level: 3,
        };
        write_footer(&mut f, payload.len() as u64, &manifest).unwrap();
        drop(f);

        let mut rf = File::open(&tmp_path).unwrap();
        let footer = read_footer(&mut rf).unwrap().expect("footer should exist");
        assert_eq!(footer.payload_offset, 8);
        assert_eq!(footer.payload_len, payload.len() as u64);
        assert_eq!(footer.manifest.app_name, "TestApp");
        assert_eq!(footer.manifest.bundle_id, "deadbeef01020304");
        assert!(footer.manifest.stdlib_zip);
        let _ = fs::remove_file(&tmp_path);
    }

    #[test]
    fn extract_archive_round_trip() {
        let tmp_dir = std::env::temp_dir().join("pybolt_core_extract_test");
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let archive_path = tmp_dir.join("bundle.bin");

        let mut raw_buf = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut raw_buf, 3).unwrap();
            write_archive_entry(&mut enc, "app/main.py", b"print('ok')").unwrap();
            write_archive_entry(&mut enc, "runtime/data.txt", b"hello").unwrap();
            enc.finish().unwrap();
        }
        fs::write(&archive_path, &raw_buf).unwrap();

        let dest = tmp_dir.join("out");
        let mut f = File::open(&archive_path).unwrap();
        let count = extract_archive(&mut f, 0, raw_buf.len() as u64, &dest).unwrap();
        assert_eq!(count, 2);
        assert_eq!(fs::read(dest.join("app/main.py")).unwrap(), b"print('ok')");
        assert_eq!(fs::read(dest.join("runtime/data.txt")).unwrap(), b"hello");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn read_footer_rejects_oversized_manifest() {
        let tmp_path = std::env::temp_dir().join("pybolt_core_oversized_manifest.bin");
        let mut f = File::create(&tmp_path).unwrap();
        f.write_all(b"STUB").unwrap();
        f.write_all(&0u64.to_le_bytes()).unwrap(); // payload_len
        f.write_all(&(MAX_MANIFEST_LEN + 1).to_le_bytes()).unwrap(); // manifest_len
        f.write_all(MAGIC_V2).unwrap();
        drop(f);

        let mut rf = File::open(&tmp_path).unwrap();
        let err = read_footer(&mut rf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_file(&tmp_path);
    }

    #[test]
    fn extract_archive_rejects_oversized_path() {
        let tmp_dir = std::env::temp_dir().join("pybolt_core_oversized_path");
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let archive_path = tmp_dir.join("bad.bin");

        let mut raw_buf = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut raw_buf, 1).unwrap();
            enc.write_all(&((MAX_ARCHIVE_PATH_LEN as u32) + 1).to_le_bytes())
                .unwrap();
            enc.finish().unwrap();
        }
        fs::write(&archive_path, &raw_buf).unwrap();

        let mut f = File::open(&archive_path).unwrap();
        let err = extract_archive(&mut f, 0, raw_buf.len() as u64, &tmp_dir.join("out")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn extract_and_link_layers_round_trip() {
        let tmp_dir = std::env::temp_dir().join("pybolt_core_layers_test");
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let exe_path = tmp_dir.join("fake_exe.bin");

        let mut layer1 = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut layer1, 1).unwrap();
            write_archive_entry(&mut enc, "runtime/a.txt", b"alpha").unwrap();
            enc.finish().unwrap();
        }
        let mut layer2 = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut layer2, 1).unwrap();
            write_archive_entry(&mut enc, "app/main.py", b"print(1)").unwrap();
            enc.finish().unwrap();
        }

        let mut exe_bytes = Vec::new();
        exe_bytes.extend_from_slice(b"STUB");
        let payload_offset = exe_bytes.len() as u64;
        exe_bytes.extend_from_slice(&layer1);
        exe_bytes.extend_from_slice(&layer2);
        fs::write(&exe_path, &exe_bytes).unwrap();

        let layers = vec![
            LayerDesc {
                name: "runtime".to_string(),
                id: "layer_rt_001".to_string(),
                offset: 0,
                len: layer1.len() as u64,
                raw_size: 5,
                file_count: 1,
                is_app: false,
                bcj_filtered: false,
                hot: true,
                embedded: true,
                blake3_compressed: None,
            },
            LayerDesc {
                name: "app".to_string(),
                id: "layer_app_001".to_string(),
                offset: layer1.len() as u64,
                len: layer2.len() as u64,
                raw_size: 8,
                file_count: 1,
                is_app: true,
                bcj_filtered: false,
                hot: true,
                embedded: true,
                blake3_compressed: None,
            },
        ];

        let layers_root = tmp_dir.join("layers");
        let bundle_dir1 = tmp_dir.join("bundle1");
        let extracted1 =
            extract_and_link_layers(&exe_path, payload_offset, &layers, &layers_root, &bundle_dir1)
                .unwrap();
        assert_eq!(extracted1, 2);
        assert_eq!(fs::read(bundle_dir1.join("runtime/a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(bundle_dir1.join("app/main.py")).unwrap(), b"print(1)");
        assert!(layers_root.join("layer_rt_001").join(READY_MARKER).is_file());
        assert!(layers_root.join("layer_rt_001").join(LAST_USED_MARKER).is_file());

        let bundle_dir2 = tmp_dir.join("bundle2");
        let extracted2 =
            extract_and_link_layers(&exe_path, payload_offset, &layers, &layers_root, &bundle_dir2)
                .unwrap();
        assert_eq!(extracted2, 0);
        assert_eq!(fs::read(bundle_dir2.join("app/main.py")).unwrap(), b"print(1)");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn footer_round_trip_with_authenticode_tail() {
        let tmp_path = std::env::temp_dir().join("pybolt_core_auth_footer_test.bin");
        let mut pe = vec![0u8; 0x160];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&0x00F0u16.to_le_bytes());
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+

        let payload = b"PAYLOAD";
        let manifest = BundleManifest {
            format_version: 3,
            app_name: "SignedApp".to_string(),
            bundle_id: "1234567890abcdef".to_string(),
            entry_script: "main.py".to_string(),
            python_exe: "python.exe".to_string(),
            python_gui_exe: None,
            python_dll: None,
            runtime_dir: "runtime".to_string(),
            app_dir: "app".to_string(),
            windowed: false,
            use_subprocess: false,
            version: None,
            uac_admin: false,
            stdlib_zip: true,
            deps_zip: false,
            onedir: false,
            frozen_shim: true,
            crash_log: false,
            persist_cache: true,
            layers: Vec::new(),
            dedup_links: Vec::new(),
            async_cold_layers: false,
            layer_sources: Vec::new(),
            patch_pubkey: None,
            patch_epoch: 0,
            file_count: 1,
            raw_size: 10,
            compressed_size: payload.len() as u64,
            zstd_level: 3,
        };

        let mut f = File::create(&tmp_path).unwrap();
        f.write_all(&pe).unwrap();
        f.write_all(payload).unwrap();
        write_footer(&mut f, payload.len() as u64, &manifest).unwrap();
        f.write_all(&[0u8; 3]).unwrap();
        let cert_offset = f.metadata().unwrap().len() as u32;
        let fake_cert = b"PKCS7_SIGNATURE_BLOB";
        f.write_all(fake_cert).unwrap();

        f.seek(SeekFrom::Start((opt + 108) as u64)).unwrap();
        f.write_all(&16u32.to_le_bytes()).unwrap();
        f.seek(SeekFrom::Start((opt + 144) as u64)).unwrap();
        f.write_all(&cert_offset.to_le_bytes()).unwrap();
        f.write_all(&(fake_cert.len() as u32).to_le_bytes()).unwrap();
        drop(f);

        let mut rf = File::open(&tmp_path).unwrap();
        let footer = read_footer(&mut rf).unwrap().expect("footer should be found before cert");
        assert_eq!(footer.manifest.app_name, "SignedApp");
        assert_eq!(footer.payload_offset, pe.len() as u64);
        let _ = fs::remove_file(&tmp_path);
    }
}

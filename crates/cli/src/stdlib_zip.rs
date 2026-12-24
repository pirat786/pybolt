use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use pybolt_core::build_cache_root_dir;

/// Returns the path relative to stdlib root if `archive_path` is a pure-Python stdlib `.py` file.
/// Supports both Windows (`runtime/Lib/<rel>.py`) and Unix (`runtime/lib/python3.X/<rel>.py`).
pub fn is_stdlib_py_archive_path(archive_path: &str) -> Option<&str> {
    if !archive_path.ends_with(".py") {
        return None;
    }
    if let Some(rel) = archive_path.strip_prefix("runtime/Lib/") {
        if !rel.starts_with("site-packages/") {
            return Some(rel);
        }
    } else if let Some(rest) = archive_path.strip_prefix("runtime/lib/") {
        if let Some((py_dir, rel)) = rest.split_once('/') {
            if py_dir.starts_with("python3") && !rel.starts_with("site-packages/") {
                return Some(rel);
            }
        }
    }
    None
}

/// Fast 256-entry table-driven CRC-32 (IEEE 802.3) for stored ZIP entries.
pub fn crc32(data: &[u8]) -> u32 {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            t[i as usize] = c;
        }
        t
    });

    let mut crc = !0u32;
    for &byte in data {
        crc = table[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Builds an uncompressed (STORE) ZIP archive in memory. Outer zstd compresses it
/// without double-compression overhead, while eliminating hundreds of NTFS files.
pub fn build_stored_zip(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    if entries.len() > u16::MAX as usize {
        bail!("stored zip exceeds 65535 entries (ZIP64 required)");
    }
    let data_bytes: usize = entries.iter().map(|(n, d)| 30 + n.len() + d.len()).sum();
    let cd_bytes: usize = entries.iter().map(|(n, _)| 46 + n.len()).sum();
    let mut out = Vec::with_capacity(data_bytes + cd_bytes + 22);
    let mut central: Vec<u8> = Vec::with_capacity(cd_bytes);

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = out.len() as u32;
        let checksum = crc32(data);
        let size = data.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // STORE
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // STORE
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory record
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn compile_py_entries_to_pyc(
    py_exe: &Path,
    entries: &[(String, Vec<u8>)],
    strict: bool,
) -> Result<Vec<(String, Vec<u8>)>> {
    let stage = std::env::temp_dir().join(format!("pybolt_pyc_{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)?;
    let _guard = TempDirGuard(stage.clone());

    for (rel, data) in entries {
        let target = stage.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, data)?;
    }

    let script = r#"
import compileall, py_compile, sys
root = sys.argv[1]
strict = sys.argv[2] == "1"
ok = compileall.compile_dir(
    root,
    legacy=True,
    quiet=2,
    optimize=0,
    workers=0,
    stripdir=root,
    invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
)
if strict and not ok:
    sys.exit(1)
"#;
    let status = Command::new(py_exe)
        .args(["-c", script])
        .arg(&stage)
        .arg(if strict { "1" } else { "0" })
        .status()
        .context("Failed to execute Python compileall for --pyc")?;

    if !status.success() {
        bail!("Python compileall failed during --pyc precompilation");
    }

    let mut out = Vec::with_capacity(entries.len());
    for (rel, orig_data) in entries {
        let pyc_rel = format!("{rel}c"); // foo.py -> foo.pyc
        let pyc_path = stage.join(&pyc_rel);
        if pyc_path.is_file() {
            out.push((pyc_rel, fs::read(&pyc_path)?));
        } else if strict {
            bail!("Failed to compile {rel} to bytecode");
        } else {
            out.push((rel.clone(), orig_data.clone()));
        }
    }

    Ok(out)
}

fn prune_zip_cache(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut zips: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("zip") {
                return None;
            }
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, p))
        })
        .collect();
    zips.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in zips.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

pub fn build_or_load_cached_zip(
    cache_subdir: &str,
    py_exe: &Path,
    pyc: bool,
    no_cache: bool,
    entries: &[(&str, &Path, blake3::Hash)],
) -> Result<Vec<u8>> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(cache_subdir.as_bytes());
    hasher.update(py_exe.to_string_lossy().as_bytes());
    hasher.update(&[u8::from(pyc)]);
    for (rel, _, hash) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(hash.as_bytes());
    }
    let key = hasher.finalize().to_hex().to_string()[..16].to_string();

    let cache_dir = build_cache_root_dir().join(cache_subdir);
    let cached_zip = cache_dir.join(format!("{key}.zip"));
    if !no_cache && cached_zip.is_file() {
        if let Ok(bytes) = fs::read(&cached_zip) {
            return Ok(bytes);
        }
    }

    let mut raw_entries = Vec::with_capacity(entries.len());
    for (rel, src_path, _) in entries {
        let data = fs::read(src_path)
            .with_context(|| format!("Failed to read file {}", src_path.display()))?;
        raw_entries.push(((*rel).to_string(), data));
    }

    let final_entries = if pyc {
        compile_py_entries_to_pyc(py_exe, &raw_entries, false)?
    } else {
        raw_entries
    };
    let zip_bytes = build_stored_zip(&final_entries)?;

    if !no_cache && fs::create_dir_all(&cache_dir).is_ok() {
        let tmp = cache_dir.join(format!("{key}.zip.tmp.{}", std::process::id()));
        if fs::write(&tmp, &zip_bytes).is_ok() {
            let _ = fs::rename(&tmp, &cached_zip);
            let _ = fs::remove_file(&tmp);
            prune_zip_cache(&cache_dir, 8);
        }
    }

    Ok(zip_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn stored_zip_contains_header_and_eocd() {
        let zip = build_stored_zip(&[("hello.py".to_string(), b"print(1)".to_vec())]).unwrap();
        assert!(zip.starts_with(&0x0403_4b50u32.to_le_bytes()));
        assert!(zip.len() > 22);
        let eocd_start = zip.len() - 22;
        assert_eq!(&zip[eocd_start..eocd_start + 4], &0x0605_4b50u32.to_le_bytes());
    }

    #[test]
    fn stdlib_py_path_matching() {
        assert_eq!(is_stdlib_py_archive_path("runtime/Lib/os.py"), Some("os.py"));
        assert_eq!(
            is_stdlib_py_archive_path("runtime/lib/python3.13/json/__init__.py"),
            Some("json/__init__.py")
        );
        assert_eq!(
            is_stdlib_py_archive_path("runtime/Lib/site-packages/foo.py"),
            None
        );
        assert_eq!(
            is_stdlib_py_archive_path("runtime/lib/python3.13/site-packages/foo.py"),
            None
        );
    }
}

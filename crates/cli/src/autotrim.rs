use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::bundle_profile::extract_site_packages_rel;
use crate::bundler::{build_bundle, BuildOptions};
use crate::collector::PackedFile;
use crate::treeshake::glob_match_ci;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrimLock {
    pub version: u32,
    #[serde(default)]
    pub kept_files: BTreeSet<String>,
    #[serde(default)]
    pub kept_packages: BTreeSet<String>,
    #[serde(default)]
    pub kept_binaries: BTreeSet<String>,
}

#[derive(Debug, Deserialize)]
struct ProbeTraceOutput {
    #[serde(default)]
    paths: Vec<String>,
}

pub fn load_trim_lock(path: &Path) -> Result<TrimLock> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read trim lock {}", path.display()))?;
    let lock: TrimLock = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse trim lock {}", path.display()))?;
    Ok(lock)
}

pub fn save_trim_lock(path: &Path, lock: &TrimLock) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(lock)?;
    fs::write(path, json)?;
    Ok(())
}

pub fn merge_trim_locks(inputs: &[PathBuf]) -> Result<TrimLock> {
    let mut merged = TrimLock {
        version: 1,
        ..Default::default()
    };
    for path in inputs {
        let lock = load_trim_lock(path)?;
        merged.kept_files.extend(lock.kept_files);
        merged.kept_packages.extend(lock.kept_packages);
        merged.kept_binaries.extend(lock.kept_binaries);
    }
    Ok(merged)
}

fn is_mandatory_keep(archive_path: &str) -> bool {
    let lower = archive_path.to_ascii_lowercase();
    if lower.starts_with("app/")
        || lower.starts_with("runtime/bin/")
        || lower == "runtime/stdlib.zip"
        || lower == "runtime/deps.zip"
        || lower == "runtime/_pybolt_ext_index.json"
        || lower.starts_with("runtime/lib/libpython")
    {
        return true;
    }

    let fname = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    if fname.starts_with("python")
        && (fname.ends_with(".exe")
            || fname.ends_with(".dll")
            || fname.contains(".so")
            || fname.ends_with(".dylib"))
    {
        return true;
    }

    // Preserve all non-site-packages stdlib files; stdlib is already statically pruned by --tree-shake
    // and dynamic runtime probes cannot cover cold error/stdlib branches (traceback, ssl, encodings).
    lower.starts_with("runtime/") && extract_site_packages_rel(archive_path).is_none()
}

/// Extracts `.../plugins/<category>/` prefix dynamically from a traced plugin file path.
fn plugin_category_prefix(lower_path: &str) -> Option<String> {
    let idx = lower_path.find("/plugins/")?;
    let after = &lower_path[idx + "/plugins/".len()..];
    let (category, _) = after.split_once('/')?;
    if category.is_empty() {
        return None;
    }
    Some(format!("{}/plugins/{category}/", &lower_path[..idx]))
}

pub fn apply_trim_lock(
    packed_files: &mut Vec<PackedFile>,
    lock: &TrimLock,
    keep_binaries: &[String],
    keep_paths: &[String],
) {
    let traced_plugin_dirs: HashSet<String> = lock
        .kept_files
        .iter()
        .filter_map(|p| plugin_category_prefix(p))
        .collect();

    packed_files.retain(|pf| {
        if is_mandatory_keep(&pf.archive_path) {
            return true;
        }
        let lower = pf.archive_path.to_ascii_lowercase();
        if lock.kept_files.contains(&lower) {
            return true;
        }
        if traced_plugin_dirs
            .iter()
            .any(|pfx| lower.starts_with(pfx.as_str()))
        {
            return true;
        }
        if let Some(fname) = Path::new(&lower).file_name().and_then(|n| n.to_str()) {
            if lock.kept_binaries.contains(fname)
                || keep_binaries.iter().any(|pat| glob_match_ci(pat, fname))
            {
                return true;
            }
        }
        if keep_paths
            .iter()
            .any(|pat| glob_match_ci(pat, &pf.archive_path))
        {
            return true;
        }
        if let Some(rel_sp) = extract_site_packages_rel(&pf.archive_path) {
            let top = rel_sp.split('/').next().unwrap_or(rel_sp).to_ascii_lowercase();
            // Keep package metadata/pure-python inside active traced packages unless it's an unused binary
            if lock.kept_packages.contains(&top) {
                let is_native = lower.ends_with(".dll")
                    || lower.ends_with(".pyd")
                    || lower.ends_with(".so")
                    || lower.contains(".so.")
                    || lower.ends_with(".dylib");
                if !is_native {
                    return true;
                }
            }
        }
        false
    });
}

fn normalize_traced_path(raw: &str, probe_dir_norm: &str) -> Option<String> {
    let norm = raw.replace('\\', "/");
    let low = norm.to_ascii_lowercase();
    let base = probe_dir_norm.trim_end_matches('/').to_ascii_lowercase();
    if let Some(rest) = low.strip_prefix(&format!("{base}/")) {
        return Some(rest.to_string());
    }
    None
}

/// Builds a temporary `--onedir` probe, launches it with `PYBOLT_TRACE_OUT` for up to
/// `timeout_secs`, collects all touched files/modules/DLLs, and writes `trim_lock_path`.
pub fn run_auto_trim_probe(
    opts: &BuildOptions,
    smoke_args: &[String],
    timeout_secs: u64,
    trim_lock_path: &Path,
) -> Result<TrimLock> {
    let probe_root = std::env::temp_dir().join(format!("pybolt_autotrim_{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe_root);
    fs::create_dir_all(&probe_root)?;

    let probe_exe_target = probe_root.join(if cfg!(windows) { "probe.exe" } else { "probe" });
    let probe_opts = BuildOptions {
        entry: opts.entry.clone(),
        output: Some(probe_exe_target.clone()),
        name: Some("pybolt_probe".to_string()),
        python_dir: opts.python_dir.clone(),
        stub_path: opts.stub_path.clone(),
        icon_path: None,
        splash_path: None,
        sign_command: None,
        version: None,
        company: None,
        description: None,
        uac_admin: false,
        use_subprocess: opts.use_subprocess,
        zstd_level: 1,
        include_site_packages: opts.include_site_packages,
        tree_shake: opts.tree_shake,
        slim: false,
        stdlib_zip: opts.stdlib_zip,
        deps_zip: opts.deps_zip,
        bytecode_only: false,
        onedir: true,
        pyc: opts.pyc,
        frozen_shim: opts.frozen_shim,
        crash_log: false,
        persist_cache: false,
        profile: false,
        windowed: opts.windowed,
        no_cache: true,
        layer_threshold_mb: opts.layer_threshold_mb,
        bcj: false,
        async_boot: false,
        thin: false,
        layer_stores: Vec::new(),
        patch_pubkey: None,
        patch_epoch: 0,
        trim_lock: None,
        hidden_imports: opts.hidden_imports.clone(),
        add_data: opts.add_data.clone(),
        extra_excludes: opts.extra_excludes.clone(),
        binary_excludes: opts.binary_excludes.clone(),
        path_excludes: opts.path_excludes.clone(),
        keep_binaries: opts.keep_binaries.clone(),
        keep_paths: opts.keep_paths.clone(),
        single_file_only: opts.single_file_only,
    };

    let report = build_bundle(&probe_opts)?;
    let probe_dir = report
        .output_path
        .parent()
        .context("Probe executable has no parent directory")?
        .to_path_buf();
    let trace_out_path = probe_root.join("trace.json");

    let mut cmd = Command::new(&report.output_path);
    cmd.env("PYBOLT_SMOKE_TEST", "1");
    cmd.env("PYBOLT_TRACE_OUT", &trace_out_path);
    cmd.args(smoke_args);
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to launch auto-trim probe {}", report.output_path.display()))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        if let Some(_status) = child.try_wait()? {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut lock = TrimLock {
        version: 1,
        ..Default::default()
    };

    if trace_out_path.is_file() {
        let raw = fs::read_to_string(&trace_out_path)?;
        if let Ok(trace) = serde_json::from_str::<ProbeTraceOutput>(&raw) {
            let probe_norm = fs::canonicalize(&probe_dir)
                .unwrap_or_else(|_| probe_dir.clone())
                .to_string_lossy()
                .replace('\\', "/");
            let probe_raw_norm = probe_dir.to_string_lossy().replace('\\', "/");

            for p in trace.paths {
                let rel = normalize_traced_path(&p, &probe_norm)
                    .or_else(|| normalize_traced_path(&p, &probe_raw_norm));
                let Some(rel) = rel else { continue };
                if let Some(fname) = Path::new(&rel).file_name().and_then(|n| n.to_str()) {
                    if fname.ends_with(".dll")
                        || fname.ends_with(".pyd")
                        || fname.ends_with(".so")
                        || fname.contains(".so.")
                        || fname.ends_with(".dylib")
                    {
                        lock.kept_binaries.insert(fname.to_string());
                    }
                }
                if let Some(sp_rel) = extract_site_packages_rel(&rel) {
                    if let Some(top) = sp_rel.split('/').next() {
                        lock.kept_packages.insert(top.to_ascii_lowercase());
                    }
                }
                lock.kept_files.insert(rel);
            }
        }
    }

    if trim_lock_path.is_file() {
        if let Ok(existing) = load_trim_lock(trim_lock_path) {
            lock.kept_files.extend(existing.kept_files);
            lock.kept_packages.extend(existing.kept_packages);
            lock.kept_binaries.extend(existing.kept_binaries);
        }
    }
    save_trim_lock(trim_lock_path, &lock)?;
    let _ = fs::remove_dir_all(&probe_root);
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_trim_lock_keeps_traced_and_mandatory() {
        let mut files = vec![
            PackedFile {
                archive_path: "app/main.py".into(),
                source_path: PathBuf::from("main.py"),
            },
            PackedFile {
                archive_path: "runtime/Lib/traceback.py".into(),
                source_path: PathBuf::from("traceback.py"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/cv2/cv2.pyd".into(),
                source_path: PathBuf::from("cv2.pyd"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/cv2/opencv_videoio_ffmpeg4100_64.dll".into(),
                source_path: PathBuf::from("ffmpeg.dll"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/fw/plugins/platforms/qwindows.dll".into(),
                source_path: PathBuf::from("qwindows.dll"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/fw/plugins/platforms/qminimal.dll".into(),
                source_path: PathBuf::from("qminimal.dll"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/fw/plugins/unused_cat/foo.dll".into(),
                source_path: PathBuf::from("foo.dll"),
            },
            PackedFile {
                archive_path: "runtime/Lib/site-packages/unused_pkg/foo.py".into(),
                source_path: PathBuf::from("foo.py"),
            },
        ];
        let mut lock = TrimLock {
            version: 1,
            ..Default::default()
        };
        lock.kept_files
            .insert("runtime/lib/site-packages/cv2/cv2.pyd".into());
        lock.kept_files
            .insert("runtime/lib/site-packages/fw/plugins/platforms/qwindows.dll".into());
        lock.kept_packages.insert("cv2".into());
        lock.kept_binaries.insert("cv2.pyd".into());

        apply_trim_lock(&mut files, &lock, &[], &[]);
        let kept: Vec<&str> = files.iter().map(|f| f.archive_path.as_str()).collect();
        assert!(kept.contains(&"app/main.py"));
        assert!(kept.contains(&"runtime/Lib/traceback.py"));
        assert!(kept.contains(&"runtime/Lib/site-packages/cv2/cv2.pyd"));
        assert!(kept.contains(&"runtime/Lib/site-packages/fw/plugins/platforms/qminimal.dll"));
        assert!(!kept.contains(&"runtime/Lib/site-packages/fw/plugins/unused_cat/foo.dll"));
        assert!(!kept.contains(&"runtime/Lib/site-packages/cv2/opencv_videoio_ffmpeg4100_64.dll"));
        assert!(!kept.contains(&"runtime/Lib/site-packages/unused_pkg/foo.py"));
    }
}

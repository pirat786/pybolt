use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use rayon::prelude::*;

use pybolt_core::{
    apply_dedup_links, bcj::apply_bcj_sections, blake3_file_hex, build_cache_root_dir, safe_join,
    write_archive_entry, write_archive_entry_from_file, write_footer, BundleManifest, LayerDesc,
};

use crate::autotrim::{apply_trim_lock, load_trim_lock};
use crate::bundle_profile::{extract_site_packages_rel, print_bundle_profile, ProfileEntry};
use crate::collector::{
    collect_app_files, collect_extra_data, collect_runtime_files, detect_python_env,
    prune_unused_qt_files, RuntimeCollectOptions,
};
use crate::hash_cache::HashCache;
use crate::pe_resources::{apply_pe_resources, patch_pe_subsystem, PePatchOptions};
use crate::stdlib_zip::{
    build_or_load_cached_zip, build_stored_zip, compile_py_entries_to_pyc,
    is_stdlib_py_archive_path,
};
use crate::treeshake::trace_imports;

pub struct BuildOptions {
    pub entry: PathBuf,
    pub output: Option<PathBuf>,
    pub name: Option<String>,
    pub python_dir: Option<PathBuf>,
    pub stub_path: Option<PathBuf>,
    pub icon_path: Option<PathBuf>,
    pub splash_path: Option<PathBuf>,
    pub sign_command: Option<String>,
    pub version: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub uac_admin: bool,
    pub use_subprocess: bool,
    pub zstd_level: i32,
    pub include_site_packages: bool,
    pub tree_shake: bool,
    pub slim: bool,
    pub stdlib_zip: bool,
    pub deps_zip: bool,
    pub bytecode_only: bool,
    pub onedir: bool,
    pub pyc: bool,
    pub frozen_shim: bool,
    pub crash_log: bool,
    pub persist_cache: bool,
    pub profile: bool,
    pub windowed: bool,
    pub no_cache: bool,
    pub layer_threshold_mb: u64,
    pub bcj: bool,
    pub async_boot: bool,
    pub thin: bool,
    pub layer_stores: Vec<String>,
    pub patch_pubkey: Option<String>,
    pub patch_epoch: u64,
    pub trim_lock: Option<PathBuf>,
    pub hidden_imports: Vec<String>,
    pub add_data: Vec<String>,
    pub extra_excludes: Vec<String>,
    pub binary_excludes: Vec<String>,
    pub path_excludes: Vec<String>,
    pub keep_binaries: Vec<String>,
    pub keep_paths: Vec<String>,
    pub single_file_only: bool,
}

pub struct BuildReport {
    pub output_path: PathBuf,
    pub bundle_id: String,
    pub file_count: u64,
    pub raw_size: u64,
    pub compressed_size: u64,
    pub final_exe_size: u64,
    pub elapsed_ms: u128,
    pub cache_hit: bool,
}

enum FileSource {
    Disk(PathBuf),
    Memory(Vec<u8>),
}

struct HashedFile {
    archive_path: String,
    source: FileSource,
    size: u64,
    hash: blake3::Hash,
}

enum LayerArtifact {
    CachedFile(PathBuf, u64),
    Memory(Vec<u8>),
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn resolve_stub_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = override_path {
        if !path.is_file() {
            bail!("Stub binary not found: {}", path.display());
        }
        return Ok(path.to_path_buf());
    }

    let stub_name = if cfg!(windows) {
        "pybolt-stub.exe"
    } else {
        "pybolt-stub"
    };

    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let candidate = dir.join(stub_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    let fallback = PathBuf::from("target").join("release").join(stub_name);
    if fallback.is_file() {
        return Ok(fallback);
    }

    bail!("Could not find `{stub_name}` next to `pybolt` or in target/release. Pass --stub <path>.");
}

fn stream_hash_file(path: &Path) -> Result<(u64, blake3::Hash)> {
    let mut f = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize()))
}

fn prune_build_cache(cache_dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    let mut zst_files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("zst") {
                return None;
            }
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, p))
        })
        .collect();
    zst_files.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, path) in zst_files.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

fn make_temp_output_path(output_path: &Path) -> PathBuf {
    let file_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "pybolt_out".to_string());
    let tmp_name = format!("{file_name}.tmp.{}", std::process::id());
    match output_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

pub fn build_bundle(opts: &BuildOptions) -> Result<BuildReport> {
    let started = Instant::now();

    let entry_abs = fs::canonicalize(&opts.entry)
        .with_context(|| format!("Entry script not found: {}", opts.entry.display()))?;

    let app_name = opts
        .name
        .clone()
        .or_else(|| {
            entry_abs
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "app".to_string());

    let output_path = opts.output.clone().unwrap_or_else(|| {
        let ext = if cfg!(windows) { ".exe" } else { "" };
        PathBuf::from("dist").join(format!("{app_name}{ext}"))
    });

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let py_env = detect_python_env(opts.python_dir.as_deref())?;
    let python_dir = &py_env.base_prefix;
    let stub_path = resolve_stub_path(opts.stub_path.as_deref())?;

    let tree_plan = if opts.tree_shake {
        Some(trace_imports(
            &py_env.executable,
            &entry_abs,
            &opts.hidden_imports,
            &opts.extra_excludes,
        )?)
    } else {
        None
    };

    let (mut entry_rel, mut packed_files) = collect_app_files(
        &entry_abs,
        &output_path,
        opts.single_file_only,
        &opts.extra_excludes,
    )?;

    let runtime = collect_runtime_files(&RuntimeCollectOptions {
        python_dir,
        stdlib_dir: &py_env.stdlib_dir,
        site_packages_dir: &py_env.site_packages,
        unix_lib_dir: py_env.lib_dir.as_deref(),
        unix_instsoname: py_env.instsoname.as_deref(),
        include_site_packages: opts.include_site_packages,
        slim: opts.tree_shake && opts.slim,
        plan: tree_plan.as_ref(),
        extra_excludes: &opts.extra_excludes,
        binary_excludes: &opts.binary_excludes,
        path_excludes: &opts.path_excludes,
        keep_binaries: &opts.keep_binaries,
        keep_paths: &opts.keep_paths,
    })?;
    packed_files.extend(runtime.files);
    if opts.tree_shake {
        if let Some(ref shake) = tree_plan {
            prune_unused_qt_files(
                &mut packed_files,
                shake,
                &opts.keep_binaries,
                &opts.keep_paths,
            );
        }
    }
    collect_extra_data(&opts.add_data, &mut packed_files)?;
    if let Some(ref lock_path) = opts.trim_lock {
        if lock_path.is_file() {
            let lock = load_trim_lock(lock_path)?;
            apply_trim_lock(&mut packed_files, &lock, &opts.keep_binaries, &opts.keep_paths);
        }
    }

    // Deterministic order for reproducible bundle IDs.
    packed_files.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    packed_files.dedup_by(|a, b| a.archive_path == b.archive_path);

    // Stream-hash all files in parallel via rayon, using incremental (size, mtime) hash cache.
    let hash_cache_path = build_cache_root_dir().join("file_hashes.tsv");
    let mut hash_cache = if !opts.no_cache {
        HashCache::load(&hash_cache_path)
    } else {
        HashCache::default()
    };

    type NewHashEntry = (PathBuf, u64, std::time::SystemTime, blake3::Hash);
    let hash_results: Vec<(HashedFile, Option<NewHashEntry>)> =
        packed_files
            .into_par_iter()
            .map(|item| -> Result<_> {
                if !opts.no_cache {
                    if let Ok(meta) = fs::metadata(&item.source_path) {
                        if let Ok(mtime) = meta.modified() {
                            let sz = meta.len();
                            if let Some(cached_h) = hash_cache.lookup(&item.source_path, sz, mtime) {
                                return Ok((
                                    HashedFile {
                                        archive_path: item.archive_path,
                                        source: FileSource::Disk(item.source_path),
                                        size: sz,
                                        hash: cached_h,
                                    },
                                    None,
                                ));
                            }
                            let (size, hash) = stream_hash_file(&item.source_path)?;
                            return Ok((
                                HashedFile {
                                    archive_path: item.archive_path,
                                    source: FileSource::Disk(item.source_path.clone()),
                                    size,
                                    hash,
                                },
                                Some((item.source_path, size, mtime, hash)),
                            ));
                        }
                    }
                }
                let (size, hash) = stream_hash_file(&item.source_path)?;
                Ok((
                    HashedFile {
                        archive_path: item.archive_path,
                        source: FileSource::Disk(item.source_path),
                        size,
                        hash,
                    },
                    None,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

    let mut hashed: Vec<HashedFile> = Vec::with_capacity(hash_results.len());
    let mut new_hashes = 0usize;
    for (hf, maybe_new) in hash_results {
        hashed.push(hf);
        if let Some((path, size, mtime, hash)) = maybe_new {
            hash_cache.insert(&path, size, mtime, hash);
            new_hashes += 1;
        }
    }
    if !opts.no_cache && new_hashes > 0 {
        let _ = hash_cache.save(&hash_cache_path);
    }

    if opts.stdlib_zip {
        let mut stdlib_items: Vec<(String, PathBuf, blake3::Hash)> = Vec::new();
        let mut kept: Vec<HashedFile> = Vec::with_capacity(hashed.len());
        for file in hashed {
            if let Some(rel) = is_stdlib_py_archive_path(&file.archive_path) {
                if let FileSource::Disk(ref p) = file.source {
                    stdlib_items.push((rel.to_string(), p.clone(), file.hash));
                    continue;
                }
            }
            kept.push(file);
        }
        if !stdlib_items.is_empty() {
            let refs: Vec<(&str, &Path, blake3::Hash)> = stdlib_items
                .iter()
                .map(|(rel, path, h)| (rel.as_str(), path.as_path(), *h))
                .collect();
            let zip_bytes =
                build_or_load_cached_zip("stdlib", &py_env.executable, opts.pyc, opts.no_cache, &refs)?;
            let hash = blake3::hash(&zip_bytes);
            let size = zip_bytes.len() as u64;
            kept.push(HashedFile {
                archive_path: "runtime/stdlib.zip".to_string(),
                source: FileSource::Memory(zip_bytes),
                size,
                hash,
            });
            kept.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
        }
        hashed = kept;
    }

    if opts.deps_zip {
        let mut pure_py_pkgs: HashMap<String, bool> = HashMap::new();
        for file in &hashed {
            if let Some(rest) = extract_site_packages_rel(&file.archive_path) {
                let top = rest.split('/').next().unwrap_or(rest).to_string();
                let is_pure_py = !top.ends_with(".dist-info")
                    && !top.ends_with(".libs")
                    && file.archive_path.ends_with(".py")
                    && matches!(file.source, FileSource::Disk(_));
                pure_py_pkgs
                    .entry(top)
                    .and_modify(|v| *v &= is_pure_py)
                    .or_insert(is_pure_py);
            }
        }
        let mut deps_items: Vec<(String, PathBuf, blake3::Hash)> = Vec::new();
        let mut kept: Vec<HashedFile> = Vec::with_capacity(hashed.len());
        for file in hashed {
            if let Some(rest) = extract_site_packages_rel(&file.archive_path) {
                let top = rest.split('/').next().unwrap_or(rest);
                if pure_py_pkgs.get(top).copied() == Some(true) {
                    if let FileSource::Disk(ref p) = file.source {
                        deps_items.push((rest.to_string(), p.clone(), file.hash));
                        continue;
                    }
                }
            }
            kept.push(file);
        }
        if !deps_items.is_empty() {
            let refs: Vec<(&str, &Path, blake3::Hash)> = deps_items
                .iter()
                .map(|(rel, path, h)| (rel.as_str(), path.as_path(), *h))
                .collect();
            let zip_bytes =
                build_or_load_cached_zip("deps", &py_env.executable, opts.pyc, opts.no_cache, &refs)?;
            let hash = blake3::hash(&zip_bytes);
            let size = zip_bytes.len() as u64;
            kept.push(HashedFile {
                archive_path: "runtime/deps.zip".to_string(),
                source: FileSource::Memory(zip_bytes),
                size,
                hash,
            });
            kept.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
        }
        hashed = kept;
    }

    if opts.bytecode_only {
        let mut py_entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut kept: Vec<HashedFile> = Vec::with_capacity(hashed.len());
        for file in hashed {
            if let Some(rel) = file.archive_path.strip_prefix("app/") {
                if rel.ends_with(".py") {
                    if let FileSource::Disk(ref p) = file.source {
                        let data = fs::read(p)
                            .with_context(|| format!("Failed to read {}", p.display()))?;
                        py_entries.push((rel.to_string(), data));
                        continue;
                    }
                }
            }
            kept.push(file);
        }
        if !py_entries.is_empty() {
            let compiled = compile_py_entries_to_pyc(&py_env.executable, &py_entries, true)?;
            let entry_pyc = format!("{entry_rel}c");
            for (rel, bytes) in compiled {
                if rel == entry_pyc {
                    entry_rel = entry_pyc.clone();
                }
                let hash = blake3::hash(&bytes);
                let size = bytes.len() as u64;
                kept.push(HashedFile {
                    archive_path: format!("app/{rel}"),
                    source: FileSource::Memory(bytes),
                    size,
                    hash,
                });
            }
            kept.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
        }
        hashed = kept;
    }

    let _ = build_stored_zip; // keep import clean if unused directly

    if opts.profile {
        let profile_entries: Vec<ProfileEntry<'_>> = hashed
            .iter()
            .map(|f| ProfileEntry {
                archive_path: &f.archive_path,
                size: f.size,
                hash: f.hash,
            })
            .collect();
        print_bundle_profile(&profile_entries, opts.stdlib_zip, opts.pyc, opts.slim);
    }

    let total_file_count = hashed.len() as u64;

    // Emit lightweight C-extension fast-path index for site-packages (.pyd/.so)
    // so BOOT_SHIM_SRC can resolve extensions without scanning sys.path directories.
    if let Some(ext_index_bytes) = build_ext_index_json(&hashed) {
        let ext_hash = blake3::hash(&ext_index_bytes);
        hashed.push(HashedFile {
            archive_path: "runtime/_pybolt_ext_index.json".to_string(),
            size: ext_index_bytes.len() as u64,
            source: FileSource::Memory(ext_index_bytes),
            hash: ext_hash,
        });
    }

    // Cross-layer BLAKE3 deduplication for identical native DLLs/binaries >= 4 KB.
    let mut dedup_links: Vec<(String, String)> = Vec::new();
    let mut seen_blobs: HashMap<blake3::Hash, String> = HashMap::new();
    let mut deduped_hashed: Vec<HashedFile> = Vec::with_capacity(hashed.len());
    for hf in hashed {
        if hf.size >= 4096 && !hf.archive_path.starts_with("app/") {
            if let Some(canonical_path) = seen_blobs.get(&hf.hash) {
                dedup_links.push((hf.archive_path, canonical_path.clone()));
                continue;
            }
            seen_blobs.insert(hf.hash, hf.archive_path.clone());
        }
        deduped_hashed.push(hf);
    }
    let hashed = deduped_hashed;

    let level = opts.zstd_level.clamp(1, 19);

    let mut bundle_hasher = blake3::Hasher::new();
    bundle_hasher.update(entry_rel.as_bytes());
    bundle_hasher.update(&[
        u8::from(opts.windowed),
        u8::from(opts.use_subprocess),
        u8::from(opts.stdlib_zip),
        u8::from(opts.deps_zip),
        u8::from(opts.bytecode_only),
        u8::from(opts.onedir),
        u8::from(opts.pyc),
        u8::from(opts.frozen_shim),
        u8::from(opts.crash_log),
        u8::from(opts.persist_cache),
        u8::from(opts.bcj),
        u8::from(opts.async_boot),
        u8::from(opts.thin),
    ]);
    bundle_hasher.update(&level.to_le_bytes());
    let mut raw_size = 0u64;
    for file in &hashed {
        bundle_hasher.update(file.archive_path.as_bytes());
        bundle_hasher.update(file.hash.as_bytes());
        raw_size += file.size;
    }
    for (dup, canon) in &dedup_links {
        bundle_hasher.update(dup.as_bytes());
        bundle_hasher.update(canon.as_bytes());
    }
    let full_hex = bundle_hasher.finalize().to_hex().to_string();
    let bundle_id = full_hex[..16].to_string();

    let splash_bmp = prepare_splash_bmp(opts.splash_path.as_deref(), &py_env.executable)?;

    if opts.onedir {
        let dir_path = if output_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            output_path.with_extension("")
        } else {
            output_path.clone()
        };
        if dir_path == Path::new(".") || dir_path == Path::new("") || dir_path.parent().is_none() {
            bail!("Refusing to overwrite unsafe --onedir target: {}", dir_path.display());
        }
        if dir_path.exists() {
            fs::remove_dir_all(&dir_path)?;
        }
        fs::create_dir_all(&dir_path)?;

        let mut destinations: Vec<(PathBuf, &HashedFile)> = Vec::with_capacity(hashed.len());
        let mut parent_dirs: HashSet<PathBuf> = HashSet::new();
        for f in &hashed {
            let dst = safe_join(&dir_path, &f.archive_path)?;
            if let Some(parent) = dst.parent() {
                parent_dirs.insert(parent.to_path_buf());
            }
            destinations.push((dst, f));
        }
        for p in parent_dirs {
            fs::create_dir_all(p)?;
        }
        destinations.into_par_iter().try_for_each(|(dst, f)| -> Result<()> {
            match &f.source {
                FileSource::Disk(src) => {
                    fs::copy(src, &dst)
                        .with_context(|| format!("Failed to copy {}", src.display()))?;
                }
                FileSource::Memory(bytes) => {
                    fs::write(&dst, bytes)?;
                }
            }
            Ok(())
        })?;
        if !dedup_links.is_empty() {
            apply_dedup_links(&dir_path, &dedup_links)?;
        }

        let exe_name = output_path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| format!("{app_name}.exe").into());
        let exe_in_dir = dir_path.join(exe_name);
        let tmp_output = make_temp_output_path(&exe_in_dir);
        let mut tmp_guard = TempFileGuard(Some(tmp_output.clone()));
        let mut stub_bytes = fs::read(&stub_path)
            .with_context(|| format!("Failed to read stub {}", stub_path.display()))?;
        patch_pe_subsystem(&mut stub_bytes, opts.windowed)?;
        fs::write(&tmp_output, &stub_bytes)?;
        set_executable_permissions(&tmp_output)?;
        apply_pe_resources(
            &tmp_output,
            &PePatchOptions {
                icon_path: opts.icon_path.as_deref(),
                splash_bmp: splash_bmp.as_deref(),
                uac_admin: opts.uac_admin,
                app_name: &app_name,
                version: opts.version.as_deref(),
                company: opts.company.as_deref(),
                description: opts.description.as_deref(),
            },
        )?;
        let mut out_file = fs::OpenOptions::new().append(true).open(&tmp_output)?;
        let manifest = BundleManifest {
            format_version: 3,
            app_name,
            bundle_id: bundle_id.clone(),
            entry_script: entry_rel,
            python_exe: runtime.python_exe,
            python_gui_exe: runtime.python_gui_exe,
            python_dll: runtime.python_dll,
            runtime_dir: "runtime".to_string(),
            app_dir: "app".to_string(),
            windowed: opts.windowed,
            use_subprocess: opts.use_subprocess,
            version: opts.version.clone(),
            uac_admin: opts.uac_admin,
            stdlib_zip: opts.stdlib_zip,
            deps_zip: opts.deps_zip,
            onedir: true,
            frozen_shim: opts.frozen_shim,
            crash_log: opts.crash_log,
            persist_cache: false,
            layers: Vec::new(),
            dedup_links,
            async_cold_layers: false,
            layer_sources: Vec::new(),
            patch_pubkey: opts.patch_pubkey.clone(),
            patch_epoch: opts.patch_epoch,
            file_count: total_file_count,
            raw_size,
            compressed_size: 0,
            zstd_level: level,
        };
        write_footer(&mut out_file, 0, &manifest)?;
        out_file.flush()?;
        drop(out_file);
        if exe_in_dir.exists() {
            let _ = fs::remove_file(&exe_in_dir);
        }
        fs::rename(&tmp_output, &exe_in_dir)?;
        tmp_guard.disarm();
        run_sign_command(opts.sign_command.as_deref(), &exe_in_dir)?;
        let final_exe_size = fs::metadata(&exe_in_dir)?.len();

        return Ok(BuildReport {
            output_path: exe_in_dir,
            bundle_id,
            file_count: total_file_count,
            raw_size,
            compressed_size: 0,
            final_exe_size,
            elapsed_ms: started.elapsed().as_millis(),
            cache_hit: false,
        });
    }

    // Dynamic package-level layer splitting by size threshold (default >= 4 MB).
    let threshold_bytes = opts.layer_threshold_mb.saturating_mul(1024 * 1024);
    let mut pkg_sizes: HashMap<&str, u64> = HashMap::new();
    for file in &hashed {
        if let Some(rest) = extract_site_packages_rel(&file.archive_path) {
            let top = rest.split('/').next().unwrap_or(rest);
            *pkg_sizes.entry(top).or_insert(0) += file.size;
        }
    }
    let heavy_pkgs: HashSet<&str> = pkg_sizes
        .into_iter()
        .filter_map(|(k, sz)| if sz >= threshold_bytes { Some(k) } else { None })
        .collect();

    let layers_cache_dir = build_cache_root_dir().join("layers");
    if !opts.no_cache {
        let _ = fs::create_dir_all(&layers_cache_dir);
    }

    let mut layer_buckets: BTreeMap<String, Vec<&HashedFile>> = BTreeMap::new();
    for file in &hashed {
        let layer_name = if file.archive_path.starts_with("app/") {
            "app".to_string()
        } else if let Some(rest) = extract_site_packages_rel(&file.archive_path) {
            let top = rest.split('/').next().unwrap_or(rest);
            if heavy_pkgs.contains(top) {
                format!("pkg-{top}")
            } else {
                "deps".to_string()
            }
        } else {
            "runtime".to_string()
        };
        layer_buckets.entry(layer_name).or_default().push(file);
    }

    let total_layers = layer_buckets.len();
    let use_bcj = opts.bcj;
    let layer_jobs: Vec<(String, Vec<&HashedFile>, String, u64, bool)> = layer_buckets
        .into_iter()
        .map(|(layer_name, mut files)| {
            // Group files by extension and 8-char filename prefix to maximize LDM/zstd locality.
            files.sort_by(|a, b| {
                let pa = Path::new(&a.archive_path);
                let pb = Path::new(&b.archive_path);
                let ext_a = pa.extension().and_then(|s| s.to_str()).unwrap_or("");
                let ext_b = pb.extension().and_then(|s| s.to_str()).unwrap_or("");
                let stem_a = pa.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let stem_b = pb.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let pfx_a = &stem_a[..stem_a.len().min(8)];
                let pfx_b = &stem_b[..stem_b.len().min(8)];
                ext_a
                    .cmp(ext_b)
                    .then_with(|| pfx_a.cmp(pfx_b))
                    .then_with(|| a.archive_path.cmp(&b.archive_path))
            });
            let mut layer_raw = 0u64;
            for f in &files {
                layer_raw += f.size;
            }
            let use_ldm = layer_raw >= 4 * 1024 * 1024;
            let mut lh = blake3::Hasher::new();
            lh.update(layer_name.as_bytes());
            lh.update(&level.to_le_bytes());
            lh.update(&[u8::from(use_bcj), u8::from(use_ldm)]);
            for f in &files {
                lh.update(f.archive_path.as_bytes());
                lh.update(f.hash.as_bytes());
            }
            let layer_id = lh.finalize().to_hex().to_string()[..16].to_string();
            (layer_name, files, layer_id, layer_raw, use_ldm)
        })
        .collect();

    let miss_count = layer_jobs
        .iter()
        .filter(|(_, _, id, _, _)| {
            opts.no_cache || !layers_cache_dir.join(format!("{id}.zst")).is_file()
        })
        .count()
        .max(1);
    let zstd_threads = (rayon::current_num_threads() / miss_count).clamp(1, 4) as u32;

    // Compress cache-miss layers in parallel; enable zstd LDM + section-aware BCJ on binaries.
    let built_layers: Vec<(String, String, u64, u64, bool, String, LayerArtifact)> = layer_jobs
        .into_par_iter()
        .map(|(layer_name, files, layer_id, layer_raw, use_ldm)| -> Result<_> {
            let cached_layer_path = layers_cache_dir.join(format!("{layer_id}.zst"));
            let file_count = files.len() as u64;

            if !opts.no_cache && cached_layer_path.is_file() {
                if let Ok(meta) = fs::metadata(&cached_layer_path) {
                    let b3 = blake3_file_hex(&cached_layer_path)?;
                    return Ok((
                        layer_name,
                        layer_id,
                        layer_raw,
                        file_count,
                        true,
                        b3,
                        LayerArtifact::CachedFile(cached_layer_path, meta.len()),
                    ));
                }
            }

            let mut copy_buf = vec![0u8; 256 * 1024];
            let use_mt = !use_ldm && zstd_threads > 1 && layer_raw >= 8 * 1024 * 1024;
            let mut write_layer_entries = |encoder: &mut dyn Write| -> Result<()> {
                for f in &files {
                    let want_bcj = use_bcj
                        && f.size <= 128 * 1024 * 1024
                        && is_bcj_binary_path(&f.archive_path);
                    match &f.source {
                        FileSource::Disk(p) if want_bcj => {
                            let mut bytes = fs::read(p)?;
                            apply_bcj_sections(&mut bytes, true);
                            write_archive_entry(encoder, &f.archive_path, &bytes)?;
                        }
                        FileSource::Disk(p) => {
                            write_archive_entry_from_file(
                                encoder,
                                &f.archive_path,
                                p,
                                f.size,
                                &mut copy_buf,
                            )?;
                        }
                        FileSource::Memory(bytes) if want_bcj => {
                            let mut cloned = bytes.clone();
                            apply_bcj_sections(&mut cloned, true);
                            write_archive_entry(encoder, &f.archive_path, &cloned)?;
                        }
                        FileSource::Memory(bytes) => {
                            write_archive_entry(encoder, &f.archive_path, bytes)?;
                        }
                    }
                }
                Ok(())
            };

            let (b3, artifact) = if !opts.no_cache {
                let tmp_zst = layers_cache_dir
                    .join(format!("{layer_id}.zst.tmp.{}", std::process::id()));
                let _tmp_zst_guard = TempFileGuard(Some(tmp_zst.clone()));
                let out_file = File::create(&tmp_zst)?;
                let mut encoder = zstd::stream::write::Encoder::new(BufWriter::new(out_file), level)?;
                if use_ldm {
                    let _ = encoder.long_distance_matching(true);
                    let _ = encoder.window_log(25);
                } else if use_mt {
                    let _ = encoder.multithread(zstd_threads);
                }
                write_layer_entries(&mut encoder)?;
                let mut writer = encoder.finish()?;
                writer.flush()?;
                drop(writer);
                if let Err(err) = fs::rename(&tmp_zst, &cached_layer_path) {
                    if !cached_layer_path.is_file() {
                        return Err(err.into());
                    }
                }
                let len = fs::metadata(&cached_layer_path)?.len();
                let b3 = blake3_file_hex(&cached_layer_path)?;
                (b3, LayerArtifact::CachedFile(cached_layer_path, len))
            } else {
                let mut buf = Vec::with_capacity((layer_raw / 3).min(16 * 1024 * 1024) as usize);
                {
                    let mut encoder = zstd::stream::write::Encoder::new(&mut buf, level)?;
                    if use_ldm {
                        let _ = encoder.long_distance_matching(true);
                        let _ = encoder.window_log(25);
                    } else if use_mt {
                        let _ = encoder.multithread(zstd_threads);
                    }
                    write_layer_entries(&mut encoder)?;
                    let writer = encoder.finish()?;
                    writer.flush()?;
                }
                let b3 = blake3::hash(&buf).to_hex().to_string();
                (b3, LayerArtifact::Memory(buf))
            };

            Ok((layer_name, layer_id, layer_raw, file_count, false, b3, artifact))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut cache_hits = 0usize;
    let mut layer_descs: Vec<LayerDesc> = Vec::with_capacity(total_layers);
    let mut compressed_size = 0u64;
    let mut async_cold_layers = false;

    let mut effective_layer_sources = opts.layer_stores.clone();
    let local_store_dir = if opts.thin {
        let local_target = opts
            .layer_stores
            .iter()
            .find(|s| !s.starts_with("http://") && !s.starts_with("https://"))
            .map(|s| PathBuf::from(s.strip_prefix("file://").unwrap_or(s.as_str())))
            .unwrap_or_else(|| {
                output_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .join("pybolt-layers")
            });
        fs::create_dir_all(&local_target)?;
        let local_str = local_target.display().to_string();
        if !effective_layer_sources.iter().any(|s| s == &local_str) {
            effective_layer_sources.push(local_str);
        }
        Some(local_target)
    } else {
        None
    };

    for (layer_name, layer_id, layer_raw, file_count, hit, b3, artifact) in &built_layers {
        if *hit {
            cache_hits += 1;
        }
        let is_app = layer_name == "app";
        let embedded = !opts.thin || is_app;
        let hot = !opts.async_boot || is_hot_layer(layer_name);
        if !hot {
            async_cold_layers = true;
        }

        let len = if embedded {
            match artifact {
                LayerArtifact::CachedFile(_, l) => *l,
                LayerArtifact::Memory(buf) => buf.len() as u64,
            }
        } else {
            if let Some(ref store_dir) = local_store_dir {
                let dst = store_dir.join(format!("{layer_id}.zst"));
                if !dst.is_file() {
                    match artifact {
                        LayerArtifact::CachedFile(src, _) => {
                            fs::copy(src, &dst)?;
                        }
                        LayerArtifact::Memory(bytes) => {
                            fs::write(&dst, bytes)?;
                        }
                    }
                }
            }
            0
        };
        let offset = if embedded { compressed_size } else { 0 };
        if embedded {
            compressed_size += len;
        }

        layer_descs.push(LayerDesc {
            is_app,
            name: layer_name.clone(),
            id: layer_id.clone(),
            offset,
            len,
            raw_size: *layer_raw,
            file_count: *file_count,
            bcj_filtered: use_bcj,
            hot,
            embedded,
            blake3_compressed: Some(b3.clone()),
        });
    }

    let cache_hit = cache_hits == total_layers && total_layers > 0;

    // Prepare stub copy with PE subsystem patch + Windows resources BEFORE appending overlay.
    let tmp_output = make_temp_output_path(&output_path);
    let mut tmp_guard = TempFileGuard(Some(tmp_output.clone()));
    let mut stub_bytes = fs::read(&stub_path)
        .with_context(|| format!("Failed to read stub {}", stub_path.display()))?;
    patch_pe_subsystem(&mut stub_bytes, opts.windowed)?;
    fs::write(&tmp_output, &stub_bytes)
        .with_context(|| format!("Failed to write temp exe {}", tmp_output.display()))?;
    set_executable_permissions(&tmp_output)?;

    apply_pe_resources(
        &tmp_output,
        &PePatchOptions {
            icon_path: opts.icon_path.as_deref(),
            splash_bmp: splash_bmp.as_deref(),
            uac_admin: opts.uac_admin,
            app_name: &app_name,
            version: opts.version.as_deref(),
            company: opts.company.as_deref(),
            description: opts.description.as_deref(),
        },
    )?;

    // Stream embedded compressed layers and manifest footer into output file.
    let mut out_file = fs::OpenOptions::new().append(true).open(&tmp_output)?;
    {
        let mut buffered = BufWriter::with_capacity(256 * 1024, &mut out_file);
        for (idx, (_, _, _, _, _, _, artifact)) in built_layers.into_iter().enumerate() {
            if !layer_descs[idx].embedded {
                continue;
            }
            match artifact {
                LayerArtifact::CachedFile(path, _) => {
                    let mut lf = File::open(&path)?;
                    io::copy(&mut lf, &mut buffered)?;
                }
                LayerArtifact::Memory(buf) => {
                    buffered.write_all(&buf)?;
                }
            }
        }
        buffered.flush()?;
    }

    let manifest = BundleManifest {
        format_version: 3,
        app_name,
        bundle_id: bundle_id.clone(),
        entry_script: entry_rel,
        python_exe: runtime.python_exe,
        python_gui_exe: runtime.python_gui_exe,
        python_dll: runtime.python_dll,
        runtime_dir: "runtime".to_string(),
        app_dir: "app".to_string(),
        windowed: opts.windowed,
        use_subprocess: opts.use_subprocess,
        version: opts.version.clone(),
        uac_admin: opts.uac_admin,
        stdlib_zip: opts.stdlib_zip,
        deps_zip: opts.deps_zip,
        onedir: false,
        frozen_shim: opts.frozen_shim,
        crash_log: opts.crash_log,
        persist_cache: opts.persist_cache,
        layers: layer_descs,
        dedup_links,
        async_cold_layers,
        layer_sources: effective_layer_sources,
        patch_pubkey: opts.patch_pubkey.clone(),
        patch_epoch: opts.patch_epoch,
        file_count: total_file_count,
        raw_size,
        compressed_size,
        zstd_level: level,
    };

    write_footer(&mut out_file, compressed_size, &manifest)?;
    out_file.flush()?;
    drop(out_file);

    if !opts.no_cache {
        prune_build_cache(&layers_cache_dir, 32);
    }

    if output_path.exists() {
        let _ = fs::remove_file(&output_path);
    }
    fs::rename(&tmp_output, &output_path)?;
    tmp_guard.disarm();
    run_sign_command(opts.sign_command.as_deref(), &output_path)?;
    let final_exe_size = fs::metadata(&output_path)?.len();

    Ok(BuildReport {
        output_path,
        bundle_id,
        file_count: hashed.len() as u64,
        raw_size,
        compressed_size,
        final_exe_size,
        elapsed_ms: started.elapsed().as_millis(),
        cache_hit,
    })
}

fn prepare_splash_bmp(splash_path: Option<&Path>, py_exe: &Path) -> Result<Option<Vec<u8>>> {
    let Some(path) = splash_path else {
        return Ok(None);
    };
    if !path.is_file() {
        bail!("Splash image not found: {}", path.display());
    }
    if path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bmp"))
    {
        return Ok(Some(fs::read(path)?));
    }

    let tmp_bmp = std::env::temp_dir().join(format!("pybolt_splash_conv_{}.bmp", std::process::id()));
    let script = "import sys; from PIL import Image; Image.open(sys.argv[1]).convert('RGB').save(sys.argv[2], format='BMP')";
    let out = Command::new(py_exe)
        .args(["-c", script])
        .arg(path)
        .arg(&tmp_bmp)
        .output()
        .context("Failed to execute Python to convert splash image to BMP")?;

    if !out.status.success() {
        let _ = fs::remove_file(&tmp_bmp);
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("Failed to convert splash image to BMP (install Pillow or pass a .bmp file): {stderr}");
    }
    let bytes = fs::read(&tmp_bmp)?;
    let _ = fs::remove_file(&tmp_bmp);
    Ok(Some(bytes))
}

fn set_executable_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)?;
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn run_sign_command(cmd_tpl: Option<&str>, exe_path: &Path) -> Result<()> {
    let Some(tpl) = cmd_tpl else {
        return Ok(());
    };
    let exe_str = exe_path.to_string_lossy().into_owned();
    let status = if cfg!(windows) {
        let cmd_line = if tpl.contains("{exe}") {
            tpl.replace("{exe}", "\"%PYBOLT_SIGN_EXE%\"")
        } else {
            format!("{tpl} \"%PYBOLT_SIGN_EXE%\"")
        };
        Command::new("cmd")
            .env("PYBOLT_SIGN_EXE", &exe_str)
            .args(["/C", &cmd_line])
            .status()?
    } else {
        let cmd_line = if tpl.contains("{exe}") {
            tpl.replace("{exe}", "\"$1\"")
        } else {
            format!("{tpl} \"$1\"")
        };
        Command::new("sh")
            .env("PYBOLT_SIGN_EXE", &exe_str)
            .args(["-c", &cmd_line, "pybolt-sign", &exe_str])
            .status()?
    };
    if !status.success() {
        bail!("Signing command failed with exit code {:?}", status.code());
    }
    Ok(())
}

fn is_bcj_binary_path(archive_path: &str) -> bool {
    let lower = archive_path.to_ascii_lowercase();
    lower.ends_with(".dll")
        || lower.ends_with(".pyd")
        || lower.ends_with(".so")
        || lower.contains(".so.")
}

fn is_hot_layer(layer_name: &str) -> bool {
    if matches!(layer_name, "app" | "runtime" | "deps") {
        return true;
    }
    let lower = layer_name.to_ascii_lowercase();
    lower == "pkg-pyqt6" || lower == "pkg-pyside6" || lower == "pkg-shiboken6"
}

fn build_ext_index_json(hashed: &[HashedFile]) -> Option<Vec<u8>> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for hf in hashed {
        let Some(rel_sp) = extract_site_packages_rel(&hf.archive_path) else {
            continue;
        };
        let lower = rel_sp.to_ascii_lowercase();
        if lower.starts_with("pyside6/") || lower.starts_with("shiboken6/") {
            continue;
        }
        if !(lower.ends_with(".pyd") || lower.ends_with(".so")) {
            continue;
        }
        // e.g. "cv2/cv2.cp312-win_amd64.pyd" -> "cv2.cv2" or "numpy/_core/_multiarray_umath...pyd"
        let fname = Path::new(rel_sp)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let stem = fname.split('.').next().unwrap_or("");
        if stem.is_empty() {
            continue;
        }
        let mod_name = if let Some((dir, _)) = rel_sp.rsplit_once('/') {
            format!("{}.{stem}", dir.replace('/', "."))
        } else {
            stem.to_string()
        };
        if let Some(rel_runtime) = hf.archive_path.strip_prefix("runtime/") {
            map.entry(mod_name).or_insert_with(|| rel_runtime.to_string());
        }
    }
    if map.is_empty() {
        return None;
    }
    serde_json::to_vec(&map).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_build_cache_keeps_newest_n() {
        let dir = std::env::temp_dir().join("pybolt_prune_cache_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for name in ["a.zst", "b.zst", "c.zst"] {
            fs::write(dir.join(name), b"data").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        prune_build_cache(&dir, 2);
        let remaining: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(remaining.len(), 2);
        assert!(remaining.contains(&"b.zst".to_string()));
        assert!(remaining.contains(&"c.zst".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }
}

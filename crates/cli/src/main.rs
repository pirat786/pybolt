mod autotrim;
mod bundle_profile;
mod bundler;
mod collector;
mod config;
mod hash_cache;
mod patch;
mod pe_resources;
mod stdlib_zip;
mod treeshake;

use std::collections::HashSet;
use std::fs::{self, File};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use pybolt_core::{
    build_cache_root_dir, cache_root_dir, layers_root_dir, read_footer, LAST_USED_MARKER,
    LAYERS_MARKER,
};

use crate::bundler::{build_bundle, resolve_stub_path, BuildOptions};
use crate::collector::detect_python_env;
use crate::config::load_config;

#[derive(Parser)]
#[command(
    name = "pybolt",
    version,
    about = "Fast Rust-based Python-to-EXE bundler with zstd, tree-shaking, PE resources, and in-process CPython"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args)]
struct BuildArgs {
    /// Path to entry Python script (optional if defined in pybolt.toml)
    entry: Option<PathBuf>,

    /// Path to pybolt.toml config file
    #[arg(long)]
    config: Option<PathBuf>,

    /// Output executable path (defaults to dist/<name>.exe)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Application name
    #[arg(short, long)]
    name: Option<String>,

    /// Override Python installation directory (base_prefix)
    #[arg(long)]
    python: Option<PathBuf>,

    /// Override path to pybolt-stub binary
    #[arg(long)]
    stub: Option<PathBuf>,

    /// Path to Windows .ico file to embed in the executable
    #[arg(long)]
    icon: Option<PathBuf>,

    /// Path to splash image (.bmp/.png) shown during cold extraction on Windows
    #[arg(long)]
    splash: Option<PathBuf>,

    /// Shell command to sign the output executable (use {exe} placeholder)
    #[arg(long)]
    sign_cmd: Option<String>,

    /// File/manifest version string (e.g. 1.0.0.0)
    #[arg(long)]
    app_version: Option<String>,

    /// Company name embedded in Windows VS_VERSIONINFO
    #[arg(long)]
    company: Option<String>,

    /// File description embedded in Windows VS_VERSIONINFO
    #[arg(long)]
    description: Option<String>,

    /// Request administrator privileges via UAC manifest
    #[arg(long)]
    uac_admin: bool,

    /// Spawn python.exe subprocess instead of loading python3X.dll in-process
    #[arg(long)]
    subprocess: bool,

    /// Zstd compression level (1..=19, default 3 for fast builds and extraction)
    #[arg(short, long)]
    level: Option<i32>,

    /// Include Lib/site-packages in the bundle
    #[arg(long)]
    site_packages: bool,

    /// Analyze imports and include only reachable stdlib / site-packages modules
    #[arg(long)]
    tree_shake: bool,

    /// Strip site-packages tests/dev files and prune unused Qt binaries via PE import analysis
    #[arg(long)]
    slim: bool,

    /// Pack pure-Python stdlib .py files into a single runtime/stdlib.zip
    #[arg(long)]
    stdlib_zip: bool,

    /// Pack pure-Python site-packages into runtime/deps.zip
    #[arg(long)]
    deps_zip: bool,

    /// Compile app/*.py to .pyc bytecode and omit .py sources from the bundle
    #[arg(long)]
    bytecode_only: bool,

    /// Output a ready-to-run directory instead of a self-extracting single executable
    #[arg(long)]
    onedir: bool,

    /// Precompile stdlib .py files to .pyc inside stdlib.zip for faster startup
    #[arg(long)]
    pyc: bool,

    /// Disable sys.frozen / sys._MEIPASS compatibility shim
    #[arg(long)]
    no_frozen_shim: bool,

    /// Write uncaught errors and tracebacks to <app>_error.txt next to the exe
    #[arg(long)]
    crash_log: bool,

    /// Extract to a temp directory and delete it on exit (no persistent cache on disk)
    #[arg(long)]
    no_persist_cache: bool,

    /// Run a quick smoke test after building
    #[arg(long)]
    smoke_test: bool,

    /// Argument passed to the executable during --smoke-test
    #[arg(long = "smoke-arg")]
    smoke_args: Vec<String>,

    /// Print top 15 largest files included in the bundle
    #[arg(long)]
    profile: bool,

    /// Patch PE subsystem to GUI (no console window)
    #[arg(long)]
    windowed: bool,

    /// Bypass incremental build cache
    #[arg(long)]
    no_cache: bool,

    /// Bundle only the entry script instead of its entire directory
    #[arg(long)]
    single_file: bool,

    /// Hidden top-level module/package to include when tree-shaking
    #[arg(long = "hidden-import")]
    hidden_imports: Vec<String>,

    /// Extra files/dirs to include, formatted as SRC=DST
    #[arg(long = "add-data")]
    add_data: Vec<String>,

    /// Module/folder name to exclude from bundling
    #[arg(long = "exclude")]
    excludes: Vec<String>,

    /// Binary filename wildcard to exclude (e.g. opencv_videoio_ffmpeg*.dll)
    #[arg(long = "binary-exclude")]
    binary_excludes: Vec<String>,

    /// Runtime path wildcard to exclude (e.g. */PyQt6/Qt6/qml)
    #[arg(long = "path-exclude")]
    path_excludes: Vec<String>,

    /// Binary filename wildcard to always keep (overrides slim/binary-exclude)
    #[arg(long = "keep-binary")]
    keep_binaries: Vec<String>,

    /// Runtime path wildcard to always keep (overrides slim/path-exclude)
    #[arg(long = "keep-path")]
    keep_paths: Vec<String>,

    /// Disable section-aware x86-64 BCJ pre-compression filter on native binaries
    #[arg(long)]
    no_bcj: bool,

    /// Two-phase async boot: extract hot layers synchronously, cold layers in background
    #[arg(long)]
    async_boot: bool,

    /// Build a thin executable embedding only app/ (heavy layers resolved via --layer-store)
    #[arg(long)]
    thin: bool,

    /// External layer store path or URL (local dir, file://, https://) for --thin builds
    #[arg(long = "layer-store")]
    layer_stores: Vec<String>,

    /// Ed25519 public key (hex or .pub file path) for verifying signed .pybpatch hot-patches
    #[arg(long = "patch-pubkey")]
    patch_pubkey: Option<String>,

    /// Monotonic anti-downgrade patch epoch (default 0)
    #[arg(long = "patch-epoch")]
    patch_epoch: Option<u64>,

    /// Run a temporary probe, trace actually used files/DLLs, and save pybolt.trim.lock
    #[arg(long)]
    auto_trim: bool,

    /// Max seconds to wait for --auto-trim probe before terminating (default 8)
    #[arg(long = "auto-trim-seconds", default_value_t = 8)]
    auto_trim_seconds: u64,

    /// Path to pybolt.trim.lock allowlist for deterministic trimming
    #[arg(long = "trim-lock")]
    trim_lock: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Pack a Python entry script and runtime into a single executable
    Build(Box<BuildArgs>),

    /// Inspect metadata embedded inside a PyBolt executable
    Inspect {
        /// Path to bundled executable
        exe: PathBuf,
    },

    /// Manage the local PyBolt extraction cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },

    /// Generate a starter pybolt.toml config file in the project directory
    Init {
        /// Entry Python script (auto-detected if omitted)
        #[arg(long)]
        entry: Option<PathBuf>,

        /// Output path for generated config (defaults to pybolt.toml)
        #[arg(short, long, default_value = "pybolt.toml")]
        output: PathBuf,

        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
    },

    /// Check PyBolt installation, stub binary, Python environment, and cache
    Doctor,

    /// Measure real launch time until visible window appears (or process exits)
    Bench {
        /// Path to bundled executable
        exe: PathBuf,

        /// Number of warm runs to measure
        #[arg(long, default_value_t = 3)]
        runs: usize,

        /// Clear this app's cache first to measure a true cold start
        #[arg(long)]
        cold: bool,

        /// Timeout per launch in milliseconds
        #[arg(long, default_value_t = 15000)]
        timeout_ms: u64,
    },

    /// Merge multiple pybolt.trim.lock files into a single cumulative lockfile
    TrimMerge {
        /// Input trim lock JSON files
        inputs: Vec<PathBuf>,

        /// Output merged lockfile path
        #[arg(short, long, default_value = "pybolt.trim.lock")]
        output: PathBuf,
    },

    /// Generate an Ed25519 keypair for signing .pybpatch updates
    Keygen {
        /// Output private key path (public key written to <output>.pub)
        #[arg(short, long, default_value = "pybolt.key")]
        output: PathBuf,
    },

    /// Create a signed .pybpatch containing only changed layers between two PyBolt executables
    Diff {
        /// Previous (baseline) PyBolt executable
        old_exe: PathBuf,
        /// New PyBolt executable
        new_exe: PathBuf,
        /// Output .pybpatch file
        #[arg(short, long)]
        output: PathBuf,
        /// Ed25519 private signing key file
        #[arg(long = "sign-key")]
        sign_key: PathBuf,
    },

    /// Apply a .pybpatch to an executable (cache-side hot-patch by default)
    Patch {
        /// Target PyBolt executable
        exe: PathBuf,
        /// Path to .pybpatch file
        patch_file: PathBuf,
        /// Rewrite the standalone executable instead of cache-side hot-patching
        #[arg(long)]
        rewrite_exe: bool,
    },
}

#[derive(Subcommand)]
enum CacheAction {
    /// List cached bundle directories and sizes
    List,
    /// Remove all cached bundle directories
    Clear,
    /// Keep only the N most recently used cached bundles
    Prune {
        #[arg(long, default_value_t = 3)]
        keep: usize,
    },
    /// Import external .zst layers into the local shared layers pool
    Import {
        /// Path to a .zst layer file or directory containing .zst layers
        source: PathBuf,
    },
}

fn format_mb(bytes: u64) -> String {
    format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn dir_size(path: &std::path::Path) -> u64 {
    walkdir::WalkDir::new(path)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Build(args) => {
            let BuildArgs {
                entry,
                config,
                output,
                name,
                python,
                stub,
                icon,
                splash,
                sign_cmd,
                app_version,
                company,
                description,
                uac_admin,
                subprocess,
                level,
                site_packages,
                tree_shake,
                slim,
                stdlib_zip,
                deps_zip,
                bytecode_only,
                onedir,
                pyc,
                no_frozen_shim,
                crash_log,
                no_persist_cache,
                smoke_test,
                smoke_args,
                profile,
                windowed,
                no_cache,
                single_file,
                hidden_imports,
                add_data,
                excludes,
                binary_excludes,
                path_excludes,
                keep_binaries,
                keep_paths,
                no_bcj,
                async_boot,
                thin,
                layer_stores,
                patch_pubkey,
                patch_epoch,
                auto_trim,
                auto_trim_seconds,
                trim_lock,
            } = *args;
            let (cfg_path, cfg) = load_config(config.as_deref(), entry.as_deref())?;
            let cfg_base = cfg_path
                .as_deref()
                .and_then(|p| p.parent())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));

            let resolve_rel = |p: PathBuf| -> PathBuf {
                if p.is_absolute() {
                    p
                } else {
                    cfg_base.join(p)
                }
            };

            let resolved_entry = entry
                .or_else(|| cfg.app.entry.map(resolve_rel))
                .context("No entry script specified. Pass <entry.py> or define app.entry in pybolt.toml.")?;

            let resolved_output = output.or_else(|| cfg.app.output.map(resolve_rel));
            let resolved_icon = icon.or_else(|| cfg.app.icon.map(resolve_rel));
            let resolved_splash = splash.or_else(|| cfg.app.splash.map(resolve_rel));

            let mut all_hidden = cfg.build.hidden_imports;
            all_hidden.extend(hidden_imports);

            let mut all_add_data = cfg.build.add_data;
            all_add_data.extend(add_data);

            let mut all_excludes = cfg.build.excludes;
            all_excludes.extend(excludes);

            let mut all_bin_excludes = cfg.build.binary_excludes;
            all_bin_excludes.extend(binary_excludes);

            let mut all_path_excludes = cfg.build.path_excludes;
            all_path_excludes.extend(path_excludes);

            let mut all_keep_binaries = cfg.build.keep_binaries;
            all_keep_binaries.extend(keep_binaries);

            let mut all_keep_paths = cfg.build.keep_paths;
            all_keep_paths.extend(keep_paths);

            if let Some(p) = &cfg_path {
                println!("Config:     {}", p.display());
            }

            let resolved_trim_lock = trim_lock
                .or_else(|| cfg.build.trim_lock.map(resolve_rel));

            let mut build_opts = BuildOptions {
                entry: resolved_entry,
                output: resolved_output,
                name: name.or(cfg.app.name),
                python_dir: python,
                stub_path: stub,
                icon_path: resolved_icon,
                splash_path: resolved_splash,
                sign_command: sign_cmd.or(cfg.app.sign_command),
                version: app_version.or(cfg.app.version),
                company: company.or(cfg.app.company),
                description: description.or(cfg.app.description),
                uac_admin: uac_admin || cfg.app.uac_admin.unwrap_or(false),
                use_subprocess: subprocess || cfg.app.subprocess.unwrap_or(false),
                zstd_level: level.or(cfg.build.zstd_level).unwrap_or(3),
                include_site_packages: site_packages || cfg.build.site_packages.unwrap_or(false),
                tree_shake: tree_shake || cfg.build.tree_shake.unwrap_or(false),
                slim: slim || cfg.build.slim.unwrap_or(false),
                stdlib_zip: stdlib_zip || cfg.build.stdlib_zip.unwrap_or(false),
                deps_zip: deps_zip || cfg.build.deps_zip.unwrap_or(false),
                bytecode_only: bytecode_only || cfg.build.bytecode_only.unwrap_or(false),
                onedir: onedir || cfg.build.onedir.unwrap_or(false),
                pyc: pyc || cfg.build.pyc.unwrap_or(false),
                frozen_shim: !no_frozen_shim && cfg.app.frozen_shim.unwrap_or(true),
                crash_log: crash_log || cfg.app.crash_log.unwrap_or(false),
                persist_cache: !no_persist_cache && cfg.app.persist_cache.unwrap_or(true),
                profile: profile || cfg.build.profile.unwrap_or(false),
                windowed: windowed || cfg.app.windowed.unwrap_or(false),
                no_cache,
                layer_threshold_mb: cfg.build.layer_threshold_mb.unwrap_or(4),
                bcj: !no_bcj && cfg.build.bcj.unwrap_or(true),
                async_boot: async_boot || cfg.build.async_boot.unwrap_or(false),
                thin: thin || cfg.build.thin.unwrap_or(false),
                layer_stores: {
                    let mut stores = cfg.build.layer_stores;
                    stores.extend(layer_stores);
                    stores
                },
                patch_pubkey: patch_pubkey
                    .or(cfg.build.patch_pubkey)
                    .map(|s| patch::resolve_pubkey_hex(&s))
                    .transpose()?,
                patch_epoch: patch_epoch.or(cfg.build.patch_epoch).unwrap_or(0),
                trim_lock: resolved_trim_lock.clone(),
                hidden_imports: all_hidden,
                add_data: all_add_data,
                extra_excludes: all_excludes,
                binary_excludes: all_bin_excludes,
                path_excludes: all_path_excludes,
                keep_binaries: all_keep_binaries,
                keep_paths: all_keep_paths,
                single_file_only: single_file || cfg.build.single_file.unwrap_or(false),
            };

            if auto_trim {
                let lock_target = resolved_trim_lock
                    .unwrap_or_else(|| cfg_base.join("pybolt.trim.lock"));
                println!("Auto-trim:  running {}s probe -> {}", auto_trim_seconds, lock_target.display());
                let lock = autotrim::run_auto_trim_probe(
                    &build_opts,
                    &smoke_args,
                    auto_trim_seconds,
                    &lock_target,
                )?;
                println!(
                    "Auto-trim:  captured {} files, {} packages, {} binaries",
                    lock.kept_files.len(),
                    lock.kept_packages.len(),
                    lock.kept_binaries.len()
                );
                build_opts.trim_lock = Some(lock_target);
            }

            let report = build_bundle(&build_opts)?;

            let ratio = if report.raw_size > 0 {
                (report.compressed_size as f64 / report.raw_size as f64) * 100.0
            } else {
                0.0
            };

            println!("Built:      {}", report.output_path.display());
            println!(
                "Bundle ID:  {} (cache_hit={})",
                report.bundle_id, report.cache_hit
            );
            println!("Files:      {}", report.file_count);
            println!(
                "Payload:    {} -> {} ({:.1}%)",
                format_mb(report.raw_size),
                format_mb(report.compressed_size),
                ratio
            );
            println!("Final EXE:  {}", format_mb(report.final_exe_size));
            println!("Build time: {} ms", report.elapsed_ms);

            if smoke_test || cfg.build.smoke_test.unwrap_or(false) {
                let mut cmd = std::process::Command::new(&report.output_path);
                cmd.env("PYBOLT_SMOKE_TEST", "1");
                cmd.args(&smoke_args);
                let mut child = cmd
                    .spawn()
                    .with_context(|| format!("Smoke test failed to spawn {}", report.output_path.display()))?;
                std::thread::sleep(std::time::Duration::from_millis(2500));
                match child.try_wait()? {
                    Some(status) if status.success() => {
                        println!("Smoke test: PASS (exited 0)");
                    }
                    Some(status) => {
                        bail!("Smoke test FAILED (exit code: {:?})", status.code());
                    }
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        println!("Smoke test: PASS (GUI stayed alive >= 2.5s)");
                    }
                }
            }
        }

        Commands::Inspect { exe } => {
            let mut file =
                File::open(&exe).with_context(|| format!("Failed to open {}", exe.display()))?;
            let Some(footer) = read_footer(&mut file)? else {
                bail!("No PyBolt overlay found in {}", exe.display());
            };
            let m = footer.manifest;
            println!("App:        {}", m.app_name);
            println!("Bundle ID:  {}", m.bundle_id);
            println!("Version:    {}", m.version.as_deref().unwrap_or("-"));
            println!("Entry:      {}/{}", m.app_dir, m.entry_script);
            println!(
                "Runtime:    {}/{} (dll={}, in_process={}, windowed={}, persist_cache={}, uac_admin={})",
                m.runtime_dir,
                m.python_exe,
                m.python_dll.as_deref().unwrap_or("-"),
                !m.use_subprocess,
                m.windowed,
                m.persist_cache,
                m.uac_admin
            );
            println!("Files:      {}", m.file_count);
            println!("Raw size:   {}", format_mb(m.raw_size));
            println!(
                "Compressed: {} (zstd level {}, format v{})",
                format_mb(m.compressed_size),
                m.zstd_level,
                m.format_version
            );
            if !m.layers.is_empty() {
                println!("Layers ({}):", m.layers.len());
                for l in &m.layers {
                    println!(
                        "  {:<18} {}  {:>7} -> {:>7}  ({} files)",
                        l.name,
                        l.id,
                        format_mb(l.raw_size),
                        format_mb(l.len),
                        l.file_count
                    );
                }
            }
        }

        Commands::Cache { action } => {
            let root = cache_root_dir();
            match action {
                CacheAction::List => {
                    let layers = layers_root_dir();
                    println!("Cache root:  {}", root.display());
                    if root.is_dir() {
                        let mut count = 0usize;
                        let mut total = 0u64;
                        for entry in fs::read_dir(&root)? {
                            let entry = entry?;
                            let path = entry.path();
                            if path.is_dir() {
                                let size = dir_size(&path);
                                total += size;
                                count += 1;
                                println!(
                                    "  {}  {}",
                                    entry.file_name().to_string_lossy(),
                                    format_mb(size)
                                );
                            }
                        }
                        println!("Bundles:     {count} entries, {} (logical/hardlinked)", format_mb(total));
                    } else {
                        println!("Bundles:     (empty)");
                    }
                    let layers_total = if layers.is_dir() { dir_size(&layers) } else { 0 };
                    println!("Layers root: {} ({})", layers.display(), format_mb(layers_total));
                }
                CacheAction::Clear => {
                    let layers = layers_root_dir();
                    let build_cache = build_cache_root_dir();
                    if root.is_dir() {
                        fs::remove_dir_all(&root)?;
                        println!("Cleared cache: {}", root.display());
                    }
                    if layers.is_dir() {
                        fs::remove_dir_all(&layers)?;
                        println!("Cleared layers: {}", layers.display());
                    }
                    if build_cache.is_dir() {
                        fs::remove_dir_all(&build_cache)?;
                        println!("Cleared build cache: {}", build_cache.display());
                    }
                    if !root.is_dir() && !layers.is_dir() && !build_cache.is_dir() {
                        println!("Cache is already empty.");
                    }
                }
                CacheAction::Prune { keep } => {
                    let mut removed = 0usize;
                    if root.is_dir() {
                        let mut entries: Vec<(u64, PathBuf)> = Vec::new();
                        for entry in fs::read_dir(&root)? {
                            let entry = entry?;
                            let path = entry.path();
                            if !path.is_dir() {
                                continue;
                            }
                            let ts = fs::read_to_string(path.join(LAST_USED_MARKER))
                                .ok()
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .unwrap_or(0);
                            entries.push((ts, path));
                        }
                        entries.sort_by_key(|a| std::cmp::Reverse(a.0));
                        for (_, path) in entries.into_iter().skip(keep) {
                            if fs::remove_dir_all(&path).is_ok() {
                                removed += 1;
                                println!("Removed: {}", path.display());
                            }
                        }
                    }

                    // GC unreferenced shared layers.
                    let mut referenced_layers: HashSet<String> = HashSet::new();
                    if root.is_dir() {
                        for entry in fs::read_dir(&root)?.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                if let Ok(content) = fs::read_to_string(p.join(LAYERS_MARKER)) {
                                    for line in content.lines() {
                                        let id = line.trim();
                                        if !id.is_empty() {
                                            referenced_layers.insert(id.to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let mut removed_layers = 0usize;
                    let layers_root = layers_root_dir();
                    if layers_root.is_dir() {
                        for entry in fs::read_dir(&layers_root)?.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                let name = entry.file_name().to_string_lossy().to_string();
                                if !referenced_layers.contains(&name) && fs::remove_dir_all(&p).is_ok() {
                                    removed_layers += 1;
                                }
                            }
                        }
                    }
                    println!(
                        "Pruned {removed} old cache entries (kept {keep}) and {removed_layers} unreferenced layer(s)."
                    );
                }
                CacheAction::Import { source } => {
                    let count = patch::import_layers_from_source(&source)?;
                    println!(
                        "Imported {count} new layer(s) into {}",
                        layers_root_dir().display()
                    );
                }
            }
        }

        Commands::Init {
            entry,
            output,
            force,
        } => {
            if output.exists() && !force {
                bail!(
                    "{} already exists. Pass --force to overwrite.",
                    output.display()
                );
            }
            let detected_entry = entry.unwrap_or_else(|| {
                for candidate in ["main.py", "app.py", "src/main.py", "run.py"] {
                    if PathBuf::from(candidate).is_file() {
                        return PathBuf::from(candidate);
                    }
                }
                PathBuf::from("main.py")
            });
            let app_name = std::env::current_dir()
                .ok()
                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
                .unwrap_or_else(|| "MyApp".to_string());
            let entry_str = detected_entry.to_string_lossy().replace('\\', "/");
            let exe_ext = if cfg!(windows) { ".exe" } else { "" };
            let template = format!(
                r#"[app]
name = "{app_name}"
entry = "{entry_str}"
output = "dist/{app_name}{exe_ext}"
windowed = false
# icon = "assets/icon.ico"
version = "1.0.0.0"
uac_admin = false

[build]
zstd_level = 3
tree_shake = true
site_packages = true
stdlib_zip = true
smoke_test = false
hidden_imports = []
excludes = ["tests", "pytest", "tkinter", "matplotlib", "pandas", "setuptools", "pip"]
binary_excludes = []
path_excludes = []
add_data = []
"#
            );
            fs::write(&output, template)
                .with_context(|| format!("Failed to write {}", output.display()))?;
            println!("Created config: {}", output.display());
            println!("Next: run `pybolt build` in this directory.");
        }

        Commands::Doctor => {
            println!("pybolt version: {}", env!("CARGO_PKG_VERSION"));
            if let Ok(exe) = std::env::current_exe() {
                println!("pybolt binary:  {}", exe.display());
            }
            match resolve_stub_path(None) {
                Ok(stub) => println!("stub binary:    {} (OK)", stub.display()),
                Err(err) => println!("stub binary:    MISSING ({err})"),
            }
            match detect_python_env(None) {
                Ok(py) => {
                    println!("python base:    {}", py.base_prefix.display());
                    println!("site-packages:  {}", py.site_packages.display());
                }
                Err(err) => println!("python env:     ERROR ({err})"),
            }
            let root = cache_root_dir();
            let total = if root.is_dir() { dir_size(&root) } else { 0 };
            println!(
                "cache root:     {} ({} logical/hardlinked)",
                root.display(),
                format_mb(total)
            );
            let layers = layers_root_dir();
            let ltotal = if layers.is_dir() { dir_size(&layers) } else { 0 };
            println!("layers cache:   {} ({})", layers.display(), format_mb(ltotal));
            let bcache = build_cache_root_dir();
            let btotal = if bcache.is_dir() { dir_size(&bcache) } else { 0 };
            println!(
                "build cache:    {} ({})",
                bcache.display(),
                format_mb(btotal)
            );
        }

        Commands::Bench {
            exe,
            runs,
            cold,
            timeout_ms,
        } => {
            if !exe.is_file() {
                bail!("Executable not found: {}", exe.display());
            }
            if cold {
                if let Ok(mut f) = File::open(&exe) {
                    if let Ok(Some(footer)) = read_footer(&mut f) {
                        let cdir = cache_root_dir().join(&footer.manifest.bundle_id);
                        if cdir.is_dir() {
                            let _ = fs::remove_dir_all(&cdir);
                        }
                        let layers_root = layers_root_dir();
                        for layer in &footer.manifest.layers {
                            let ldir = layers_root.join(&layer.id);
                            if ldir.is_dir() {
                                let _ = fs::remove_dir_all(&ldir);
                            }
                        }
                    }
                }
            }

            let total_runs = if cold { runs + 1 } else { runs.max(1) };
            println!("Benchmarking: {}", exe.display());
            for i in 0..total_runs {
                let label = if cold && i == 0 {
                    "Cold (1st)".to_string()
                } else {
                    let warm_idx = if cold { i } else { i + 1 };
                    format!("Warm #{warm_idx}")
                };
                let (elapsed_ms, detail) = measure_exe_launch(&exe, timeout_ms)?;
                println!("  {label:<12} {:>6} ms  ({detail})", elapsed_ms);
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        }

        Commands::TrimMerge { inputs, output } => {
            if inputs.is_empty() {
                bail!("Provide at least one trim lock file to merge.");
            }
            let merged = autotrim::merge_trim_locks(&inputs)?;
            autotrim::save_trim_lock(&output, &merged)?;
            println!(
                "Merged {} lockfile(s) -> {} ({} files, {} packages, {} binaries)",
                inputs.len(),
                output.display(),
                merged.kept_files.len(),
                merged.kept_packages.len(),
                merged.kept_binaries.len()
            );
        }

        Commands::Keygen { output } => {
            patch::run_keygen(&output)?;
        }

        Commands::Diff {
            old_exe,
            new_exe,
            output,
            sign_key,
        } => {
            patch::run_diff(&old_exe, &new_exe, &output, &sign_key)?;
        }

        Commands::Patch {
            exe,
            patch_file,
            rewrite_exe,
        } => {
            patch::run_patch(&exe, &patch_file, rewrite_exe)?;
        }
    }

    Ok(())
}

#[cfg(windows)]
fn find_visible_window_title(target_pid: u32) -> Option<String> {
    use std::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            cb: unsafe extern "system" fn(hwnd: *mut c_void, lparam: isize) -> i32,
            lparam: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: *mut c_void, buf: *mut u16, max_count: i32) -> i32;
    }

    struct SearchState {
        target_pid: u32,
        title: Option<String>,
    }

    unsafe extern "system" fn enum_cb(hwnd: *mut c_void, lparam: isize) -> i32 {
        let state = &mut *(lparam as *mut SearchState);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == state.target_pid && IsWindowVisible(hwnd) != 0 {
            let mut buf = [0u16; 256];
            let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if len > 0 {
                state.title = Some(String::from_utf16_lossy(&buf[..len as usize]));
                return 0;
            }
        }
        1
    }

    let mut state = SearchState {
        target_pid,
        title: None,
    };
    unsafe {
        EnumWindows(enum_cb, &mut state as *mut SearchState as isize);
    }
    state.title
}

fn measure_exe_launch(exe: &std::path::Path, timeout_ms: u64) -> Result<(u128, String)> {
    let start = std::time::Instant::now();
    let mut child = std::process::Command::new(exe)
        .spawn()
        .with_context(|| format!("Failed to spawn {}", exe.display()))?;
    #[cfg(windows)]
    let pid = child.id();

    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((
                start.elapsed().as_millis(),
                format!("exited code={:?}", status.code()),
            ));
        }

        #[cfg(windows)]
        if let Some(title) = find_visible_window_title(pid) {
            let elapsed = start.elapsed().as_millis();
            let _ = child.kill();
            let _ = child.wait();
            return Ok((elapsed, format!("window: \"{title}\"")));
        }

        if start.elapsed().as_millis() as u64 >= timeout_ms {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((start.elapsed().as_millis(), "timeout".to_string()));
        }

        std::thread::sleep(std::time::Duration::from_millis(15));
    }
}

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use walkdir::{DirEntry, WalkDir};

use crate::pe_resources::parse_pe_imports_from_file;
use crate::treeshake::{glob_match_ci, TreeShakePlan};

const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    ".pybolt-cache",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
];

const STDLIB_EXCLUDED_DIRS: &[&str] = &[
    "test",
    "tests",
    "idlelib",
    "turtledemo",
    "ensurepip",
    "pydoc_data",
    "lib2to3",
];

const RUNTIME_DEV_EXTENSIONS: &[&str] = &[".pyc", ".pyo", ".pyi", ".pdb", ".lib", ".a"];

const SLIM_DEV_EXTENSIONS: &[&str] = &[
    ".h", ".c", ".cpp", ".pxd", ".pyx", ".md", ".rst", ".map",
];

#[derive(Debug)]
pub struct PackedFile {
    pub archive_path: String,
    pub source_path: PathBuf,
}

pub struct PythonEnv {
    pub executable: PathBuf,
    pub base_prefix: PathBuf,
    pub stdlib_dir: PathBuf,
    pub site_packages: PathBuf,
    pub lib_dir: Option<PathBuf>,
    pub instsoname: Option<String>,
}

pub struct RuntimeCollectOptions<'a> {
    pub python_dir: &'a Path,
    pub stdlib_dir: &'a Path,
    pub site_packages_dir: &'a Path,
    pub unix_lib_dir: Option<&'a Path>,
    pub unix_instsoname: Option<&'a str>,
    pub include_site_packages: bool,
    pub slim: bool,
    pub plan: Option<&'a TreeShakePlan>,
    pub extra_excludes: &'a [String],
    pub binary_excludes: &'a [String],
    pub path_excludes: &'a [String],
    pub keep_binaries: &'a [String],
    pub keep_paths: &'a [String],
}

pub struct CollectedRuntime {
    pub python_exe: String,
    pub python_gui_exe: Option<String>,
    pub python_dll: Option<String>,
    pub files: Vec<PackedFile>,
}

pub fn python_exe_from_dir(python_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        let root = python_dir.join("python.exe");
        if root.is_file() {
            return root;
        }
        let scripts = python_dir.join("Scripts").join("python.exe");
        if scripts.is_file() {
            return scripts;
        }
        root
    } else {
        python_dir.join("bin").join("python3")
    }
}

pub fn detect_python_env(override_dir: Option<&Path>) -> Result<PythonEnv> {
    let probe_args = [
        "-c",
        "import json, sys, sysconfig; p=sysconfig.get_paths(); print(json.dumps({'exe': sys.executable, 'base': sys.base_prefix, 'stdlib': p.get('stdlib',''), 'sp': p.get('purelib',''), 'libdir': sysconfig.get_config_var('LIBDIR') or '', 'instsoname': sysconfig.get_config_var('INSTSONAME') or ''}))",
    ];

    let output = if let Some(dir) = override_dir {
        if !dir.is_dir() {
            bail!("Python directory does not exist: {}", dir.display());
        }
        let exe = python_exe_from_dir(dir);
        if exe.is_file() {
            Command::new(&exe).args(probe_args).output().ok()
        } else {
            None
        }
    } else {
        Some(
            Command::new("python")
                .args(probe_args)
                .output()
                .or_else(|_| Command::new("python3").args(probe_args).output())
                .context("Failed to execute `python` to detect environment. Pass --python <dir>.")?,
        )
    };

    if let Some(out) = output {
        if out.status.success() {
            let val: serde_json::Value = serde_json::from_slice(&out.stdout)
                .context("Failed to parse Python environment JSON")?;
            let base_prefix = PathBuf::from(
                val.get("base")
                    .and_then(|v| v.as_str())
                    .context("Missing base_prefix in Python output")?,
            );
            let executable = val
                .get("exe")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| python_exe_from_dir(&base_prefix));
            let stdlib_dir = PathBuf::from(
                val.get("stdlib")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
            let site_packages = PathBuf::from(
                val.get("sp")
                    .and_then(|v| v.as_str())
                    .context("Missing site_packages in Python output")?,
            );
            let lib_dir = val
                .get("libdir")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let instsoname = val
                .get("instsoname")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from);
            if !base_prefix.is_dir() {
                bail!("Detected Python directory does not exist: {}", base_prefix.display());
            }
            return Ok(PythonEnv {
                executable,
                base_prefix,
                stdlib_dir,
                site_packages,
                lib_dir,
                instsoname,
            });
        }
    }

    if let Some(dir) = override_dir {
        let executable = python_exe_from_dir(dir);
        let stdlib_dir = if cfg!(windows) {
            dir.join("Lib")
        } else {
            let unix_lib = dir.join("lib");
            fs::read_dir(&unix_lib)
                .ok()
                .and_then(|rd| {
                    rd.flatten().map(|e| e.path()).find(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .map(|n| n.starts_with("python3"))
                                .unwrap_or(false)
                    })
                })
                .unwrap_or(unix_lib)
        };
        let sp = stdlib_dir.join("site-packages");
        return Ok(PythonEnv {
            executable,
            base_prefix: dir.to_path_buf(),
            stdlib_dir,
            site_packages: sp,
            lib_dir: None,
            instsoname: None,
        });
    }

    bail!("`python` exited with non-zero status while detecting Python environment");
}

fn is_excluded_binary(
    filename: &str,
    binary_excludes: &[String],
    keep_binaries: &[String],
) -> bool {
    if keep_binaries.iter().any(|pat| glob_match_ci(pat, filename)) {
        return false;
    }
    binary_excludes
        .iter()
        .any(|pat| glob_match_ci(pat, filename))
}

fn is_excluded_path(rel_path: &str, path_excludes: &[String], keep_paths: &[String]) -> bool {
    if keep_paths.iter().any(|pat| glob_match_ci(pat, rel_path)) {
        return false;
    }
    path_excludes
        .iter()
        .any(|pat| glob_match_ci(pat, rel_path))
}

fn should_skip_app_entry(entry: &DirEntry, extra_excludes: &[String]) -> bool {
    let name = entry.file_name().to_string_lossy();
    if entry.file_type().is_dir() && DEFAULT_EXCLUDED_DIRS.contains(&name.as_ref()) {
        return true;
    }
    if entry.file_type().is_file() {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".pyc") || lower.ends_with(".pyo") {
            return true;
        }
    }
    extra_excludes.iter().any(|pat| name.as_ref() == pat.as_str())
}

fn should_skip_runtime_subentry(
    entry: &DirEntry,
    slim: bool,
    extra_excludes: &[String],
    binary_excludes: &[String],
    keep_binaries: &[String],
) -> bool {
    let name = entry.file_name().to_string_lossy();
    if entry.file_type().is_dir()
        && (name == "__pycache__"
            || (slim
                && (name == "tests"
                    || name == "test"
                    || STDLIB_EXCLUDED_DIRS.contains(&name.as_ref()))))
    {
        return true;
    }
    if entry.file_type().is_file() {
        let lower = name.to_ascii_lowercase();
        if RUNTIME_DEV_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
            return true;
        }
        if slim && SLIM_DEV_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
            return true;
        }
        if is_excluded_binary(&name, binary_excludes, keep_binaries) {
            return true;
        }
    }
    extra_excludes
        .iter()
        .any(|pat| name.as_ref() == pat.as_str())
}

pub fn collect_app_files(
    entry_abs: &Path,
    output_path: &Path,
    single_file_only: bool,
    extra_excludes: &[String],
) -> Result<(String, Vec<PackedFile>)> {
    let entry_name = entry_abs
        .file_name()
        .context("Entry script has no filename")?
        .to_string_lossy()
        .to_string();

    if single_file_only {
        return Ok((
            entry_name.clone(),
            vec![PackedFile {
                archive_path: format!("app/{entry_name}"),
                source_path: entry_abs.to_path_buf(),
            }],
        ));
    }

    let entry_parent = entry_abs
        .parent()
        .context("Entry script has no parent directory")?;

    let is_src_pkg = entry_parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("src"))
        && entry_parent.join("__init__.py").is_file()
        && entry_parent.parent().is_some();

    let (app_root, entry_rel) = if is_src_pkg {
        (entry_parent.parent().unwrap(), format!("src/{entry_name}"))
    } else {
        (entry_parent, entry_name)
    };

    let out_dir_canon = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| fs::canonicalize(p).ok());
    let out_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string());
    let tmp_prefix = out_name.as_ref().map(|n| format!("{n}.tmp."));

    let mut files = Vec::new();
    let walker = WalkDir::new(app_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if should_skip_app_entry(e, extra_excludes) {
                return false;
            }
            // Skip top-level build/output artifact folders unless they are real Python packages.
            if e.depth() == 1 && e.file_type().is_dir() {
                let dname = e.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(dname.as_str(), "dist" | "dist_pybolt" | "build")
                    && !e.path().join("__init__.py").is_file()
                {
                    return false;
                }
            }
            true
        });

    for item in walker {
        let entry = item?;
        if !entry.file_type().is_file() {
            continue;
        }
        if let (Some(ref out_dir), Some(ref name)) = (&out_dir_canon, &out_name) {
            if entry.path().parent() == Some(out_dir.as_path()) {
                let fname = entry.file_name().to_string_lossy();
                if fname.as_ref() == name.as_str()
                    || tmp_prefix
                        .as_ref()
                        .is_some_and(|pref| fname.starts_with(pref.as_str()))
                {
                    continue;
                }
            }
        }
        let rel = entry
            .path()
            .strip_prefix(app_root)
            .context("Failed to compute relative app path")?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        files.push(PackedFile {
            archive_path: format!("app/{rel_str}"),
            source_path: entry.path().to_path_buf(),
        });
    }

    Ok((entry_rel, files))
}

fn push_tree_filtered(
    strip_root: &Path,
    archive_prefix: &str,
    target: &Path,
    opts: &RuntimeCollectOptions<'_>,
    files: &mut Vec<PackedFile>,
) -> Result<()> {
    if target.is_file() {
        let name = target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if is_excluded_binary(&name, opts.binary_excludes, opts.keep_binaries) {
            return Ok(());
        }
        let rel = target.strip_prefix(strip_root)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let archive_rel = if archive_prefix.is_empty() {
            rel_str
        } else {
            format!("{archive_prefix}/{rel_str}")
        };
        if !opts.path_excludes.is_empty()
            && is_excluded_path(&archive_rel, opts.path_excludes, opts.keep_paths)
        {
            return Ok(());
        }
        files.push(PackedFile {
            archive_path: format!("runtime/{archive_rel}"),
            source_path: target.to_path_buf(),
        });
        return Ok(());
    }

    if !target.is_dir() {
        return Ok(());
    }

    let walker = WalkDir::new(target)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if should_skip_runtime_subentry(
                e,
                opts.slim,
                opts.extra_excludes,
                opts.binary_excludes,
                opts.keep_binaries,
            ) {
                return false;
            }
            if !opts.path_excludes.is_empty() {
                if let Ok(rel) = e.path().strip_prefix(strip_root) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    let archive_rel = if archive_prefix.is_empty() {
                        rel_str
                    } else {
                        format!("{archive_prefix}/{rel_str}")
                    };
                    if is_excluded_path(&archive_rel, opts.path_excludes, opts.keep_paths) {
                        return false;
                    }
                }
            }
            true
        });

    for item in walker {
        let entry = item?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(strip_root)?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let archive_rel = if archive_prefix.is_empty() {
            rel_str
        } else {
            format!("{archive_prefix}/{rel_str}")
        };
        files.push(PackedFile {
            archive_path: format!("runtime/{archive_rel}"),
            source_path: entry.path().to_path_buf(),
        });
    }
    Ok(())
}

pub fn collect_runtime_files(opts: &RuntimeCollectOptions<'_>) -> Result<CollectedRuntime> {
    let mut files = Vec::new();

    let mut python_exe = None;
    let mut python_gui_exe = None;
    let mut python_dll = None;

    for entry in fs::read_dir(opts.python_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        let keep = lower == "python.exe"
            || lower == "pythonw.exe"
            || lower.ends_with(".dll")
            || lower.ends_with("._pth")
            || lower == "python";
        if keep {
            if lower == "python.exe" || lower == "python" {
                python_exe = Some(name.clone());
            } else if lower == "pythonw.exe" {
                python_gui_exe = Some(name.clone());
            } else if lower.starts_with("python3")
                && lower.ends_with(".dll")
                && lower != "python3.dll"
            {
                python_dll = Some(name.clone());
            }
            files.push(PackedFile {
                archive_path: format!("runtime/{name}"),
                source_path: path,
            });
        }
    }

    // On Linux/macOS also include bin/python3 and lib/libpython3.X.{so,dylib}.
    if !cfg!(windows) {
        let bin_dir = opts.python_dir.join("bin");
        if bin_dir.is_dir() {
            for candidate in ["python3", "python"] {
                let p = bin_dir.join(candidate);
                if p.is_file() {
                    if python_exe.is_none() {
                        python_exe = Some(format!("bin/{candidate}"));
                    }
                    files.push(PackedFile {
                        archive_path: format!("runtime/bin/{candidate}"),
                        source_path: p,
                    });
                }
            }
        }
        let base_lib_dir = opts.python_dir.join("lib");
        let mut lib_search_dirs: Vec<PathBuf> = Vec::new();
        if let Some(ld) = opts.unix_lib_dir {
            if ld.is_dir() {
                lib_search_dirs.push(ld.to_path_buf());
            }
        }
        if base_lib_dir.is_dir() && !lib_search_dirs.iter().any(|d| d == &base_lib_dir) {
            lib_search_dirs.push(base_lib_dir);
        }

        if let Some(soname) = opts.unix_instsoname {
            let lower = soname.to_ascii_lowercase();
            if lower.contains(".so") || lower.ends_with(".dylib") {
                for dir in &lib_search_dirs {
                    let candidate = dir.join(soname);
                    if candidate.is_file() {
                        python_dll = Some(format!("lib/{soname}"));
                        files.push(PackedFile {
                            archive_path: format!("runtime/lib/{soname}"),
                            source_path: candidate,
                        });
                        break;
                    }
                }
            }
        }

        if python_dll.is_none() {
            let mut seen_canonical: HashSet<PathBuf> = HashSet::new();
            for dir in &lib_search_dirs {
                for entry in fs::read_dir(dir)?.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_string();
                    let lower = name.to_ascii_lowercase();
                    if lower.starts_with("libpython")
                        && (lower.contains(".so") || lower.ends_with(".dylib"))
                    {
                        let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                        if !seen_canonical.insert(canon) {
                            continue;
                        }
                        if lower != "libpython3.so" || python_dll.is_none() {
                            python_dll = Some(format!("lib/{name}"));
                        }
                        files.push(PackedFile {
                            archive_path: format!("runtime/lib/{name}"),
                            source_path: p,
                        });
                    }
                }
            }
        }
    }

    let python_exe = python_exe
        .context("Could not find python executable in detected Python directory")?;

    let needs_tcl = match opts.plan {
        Some(shake) => {
            shake.stdlib_entries.contains("tkinter")
                || shake.stdlib_entries.contains("_tkinter")
        }
        None => true,
    };
    let sqlite_excluded = opts.extra_excludes.iter().any(|e| e == "sqlite3")
        || opts.plan.is_some_and(|shake| {
            !shake.stdlib_entries.contains("sqlite3") && !shake.stdlib_entries.contains("_sqlite3")
        });

    // DLLs directory (stdlib C extensions like _ssl.pyd, sqlite3.dll, etc.).
    let dlls_dir = opts.python_dir.join("DLLs");
    if dlls_dir.is_dir() {
        for item in WalkDir::new(&dlls_dir).follow_links(false) {
            let entry = item?;
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("_test") && lower.ends_with(".pyd") {
                continue;
            }
            if !needs_tcl
                && (lower == "_tkinter.pyd"
                    || ((lower.starts_with("tcl") || lower.starts_with("tk"))
                        && lower.ends_with(".dll")))
            {
                continue;
            }
            if sqlite_excluded && (lower == "_sqlite3.pyd" || lower == "sqlite3.dll") {
                continue;
            }
            if is_excluded_binary(&name, opts.binary_excludes, opts.keep_binaries) {
                continue;
            }
            let rel = entry.path().strip_prefix(opts.python_dir)?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            files.push(PackedFile {
                archive_path: format!("runtime/{rel_str}"),
                source_path: entry.path().to_path_buf(),
            });
        }
    }

    let lib_dir = if opts.stdlib_dir.is_dir() {
        opts.stdlib_dir.to_path_buf()
    } else {
        opts.python_dir.join("Lib")
    };
    let lib_archive_prefix = if cfg!(windows) {
        "Lib".to_string()
    } else {
        let py_dir_name = lib_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("python3");
        format!("lib/{py_dir_name}")
    };

    if lib_dir.is_dir() {
        for entry in fs::read_dir(&lib_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "__pycache__" || name == "site-packages" {
                continue;
            }
            if STDLIB_EXCLUDED_DIRS.contains(&name.as_str()) {
                let explicitly_used = opts
                    .plan
                    .is_some_and(|shake| shake.stdlib_entries.contains(&name));
                if !explicitly_used {
                    continue;
                }
            }
            push_tree_filtered(&lib_dir, &lib_archive_prefix, &entry.path(), opts, &mut files)?;
        }

        if opts.include_site_packages && opts.site_packages_dir.is_dir() {
            let sp_archive_prefix = format!("{lib_archive_prefix}/site-packages");
            for entry in fs::read_dir(opts.site_packages_dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(shake) = opts.plan {
                    if !shake.site_packages_entries.contains(&name) {
                        continue;
                    }
                }
                let entry_path = entry.path();
                if let Some(allowed_subs) = opts
                    .plan
                    .and_then(|shake| shake.subpackage_allowlist.get(&name))
                {
                    if entry_path.is_dir() {
                        for sub_entry in fs::read_dir(&entry_path)?.flatten() {
                            let sp = sub_entry.path();
                            let sname = sub_entry.file_name().to_string_lossy().to_string();
                            if sp.is_dir()
                                && sp.join("__init__.py").is_file()
                                && !allowed_subs.contains(&sname)
                            {
                                let rel_sub = format!("{sp_archive_prefix}/{name}/{sname}");
                                if !opts
                                    .keep_paths
                                    .iter()
                                    .any(|pat| glob_match_ci(pat, &rel_sub))
                                {
                                    continue;
                                }
                            }
                            push_tree_filtered(
                                opts.site_packages_dir,
                                &sp_archive_prefix,
                                &sp,
                                opts,
                                &mut files,
                            )?;
                        }
                        continue;
                    }
                }
                push_tree_filtered(
                    opts.site_packages_dir,
                    &sp_archive_prefix,
                    &entry_path,
                    opts,
                    &mut files,
                )?;
            }
        }
    }

    // Copy tcl/tk data directory if tkinter is used (required on Windows for tkinter GUIs).
    let tcl_dir = opts.python_dir.join("tcl");
    if cfg!(windows) && needs_tcl && tcl_dir.is_dir() {
        for item in WalkDir::new(&tcl_dir).follow_links(false) {
            let entry = item?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry.path().strip_prefix(opts.python_dir)?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            files.push(PackedFile {
                archive_path: format!("runtime/{rel_str}"),
                source_path: entry.path().to_path_buf(),
            });
        }
    }

    Ok(CollectedRuntime {
        python_exe,
        python_gui_exe,
        python_dll,
        files,
    })
}

pub fn collect_extra_data(specs: &[String], files: &mut Vec<PackedFile>) -> Result<()> {
    for spec in specs {
        let (src_str, dst_str) = spec
            .split_once('=')
            .or_else(|| spec.split_once(';'))
            .with_context(|| format!("Invalid --add-data format `{spec}`. Use `SRC=DST`."))?;
        let src = Path::new(src_str);
        if !src.exists() {
            bail!("--add-data source does not exist: {}", src.display());
        }
        let dst_prefix = dst_str.trim_matches(&['/', '\\'][..]).replace('\\', "/");
        if src.is_file() {
            let filename = src
                .file_name()
                .context("Invalid data filename")?
                .to_string_lossy();
            let archive_path = if dst_prefix.is_empty() {
                format!("app/{filename}")
            } else {
                format!("app/{dst_prefix}/{filename}")
            };
            files.push(PackedFile {
                archive_path,
                source_path: src.to_path_buf(),
            });
        } else {
            for item in WalkDir::new(src).follow_links(false) {
                let entry = item?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = entry.path().strip_prefix(src)?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let archive_path = if dst_prefix.is_empty() {
                    format!("app/{rel_str}")
                } else {
                    format!("app/{dst_prefix}/{rel_str}")
                };
                files.push(PackedFile {
                    archive_path,
                    source_path: entry.path().to_path_buf(),
                });
            }
        }
    }
    Ok(())
}

/// Prunes unused Qt `.pyd` and `Qt6*.dll` files using real PE Import Table traversal
/// seeded from traced Qt submodules and essential runtime GUI plugin folders.
pub fn prune_unused_qt_files(
    packed_files: &mut Vec<PackedFile>,
    plan: &TreeShakePlan,
    keep_binaries: &[String],
    keep_paths: &[String],
) {
    const ESSENTIAL_PLUGIN_DIRS: &[&str] = &[
        "plugins/platforms/",
        "plugins/styles/",
        "plugins/imageformats/",
        "plugins/iconengines/",
        "plugins/tls/",
    ];

    for (framework, direct_mods) in &plan.direct_submods {
        if direct_mods.is_empty() {
            continue;
        }
        let fw_needle = format!("/{}/", framework.to_ascii_lowercase());
        let has_qt_dlls = packed_files.iter().any(|pf| {
            let ap_low = pf.archive_path.to_ascii_lowercase();
            if !ap_low.contains(&fw_needle) {
                return false;
            }
            Path::new(&ap_low)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|fname| fname.starts_with("qt6") && fname.ends_with(".dll"))
        });
        if !has_qt_dlls {
            continue;
        }
        let mut fw_bins: HashMap<String, PathBuf> = HashMap::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut kept_bins: HashSet<String> = HashSet::new();

        let mut seed_mods: HashSet<String> = direct_mods
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        seed_mods.insert("qtcore".to_string());
        seed_mods.insert("qtgui".to_string());

        for pf in packed_files.iter() {
            let ap_low = pf.archive_path.to_ascii_lowercase();
            if !ap_low.contains(&fw_needle) {
                continue;
            }
            let Some(fname) = Path::new(&ap_low).file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(fname.ends_with(".dll") || fname.ends_with(".pyd")) {
                continue;
            }
            let fname_owned = fname.to_string();
            fw_bins
                .entry(fname_owned.clone())
                .or_insert_with(|| pf.source_path.clone());

            let is_seeded_pyd = fname_owned.ends_with(".pyd")
                && (fname_owned.starts_with("sip")
                    || fname_owned.starts_with("shiboken")
                    || seed_mods.iter().any(|m| {
                        fname_owned == format!("{m}.pyd")
                            || fname_owned.starts_with(&format!("{m}."))
                    }));
            let is_essential_plugin = (seed_mods.contains("qtpdf") || fname_owned != "qpdf.dll")
                && ESSENTIAL_PLUGIN_DIRS.iter().any(|p| ap_low.contains(p));
            let is_explicit_keep = keep_binaries
                .iter()
                .any(|pat| glob_match_ci(pat, &fname_owned))
                || keep_paths
                    .iter()
                    .any(|pat| glob_match_ci(pat, &pf.archive_path));

            if (is_seeded_pyd || is_essential_plugin || is_explicit_keep)
                && kept_bins.insert(fname_owned.clone())
            {
                queue.push_back(fname_owned);
            }
        }

        let mut parsed_any_pe = false;
        while let Some(bin_name) = queue.pop_front() {
            let Some(src_path) = fw_bins.get(&bin_name) else {
                continue;
            };
            let imports = parse_pe_imports_from_file(src_path);
            if !imports.is_empty() {
                parsed_any_pe = true;
            }
            for dep in imports {
                if fw_bins.contains_key(&dep) && kept_bins.insert(dep.clone()) {
                    queue.push_back(dep);
                }
            }
        }

        if !parsed_any_pe || kept_bins.is_empty() {
            continue;
        }

        let has_qml = kept_bins.contains("qt6qml.dll") || kept_bins.contains("qt6quick.dll");
        let has_multimedia = kept_bins.contains("qt6multimedia.dll");
        let has_sql = kept_bins.contains("qt6sql.dll");
        let has_designer = kept_bins.contains("qt6designer.dll");
        let has_pos = kept_bins.contains("qt6positioning.dll");
        let has_sensors = kept_bins.contains("qt6sensors.dll");
        let has_webengine = kept_bins.contains("qt6webenginecore.dll");
        let has_print = kept_bins.contains("qt6printsupport.dll");
        let has_tts = kept_bins.contains("qt6texttospeech.dll");
        let has_canbus = kept_bins.contains("qt6serialbus.dll");
        let has_netinfo = kept_bins.contains("qt6network.dll");
        let has_scxml = kept_bins.contains("qt6scxml.dll");
        let has_3d = kept_bins
            .iter()
            .any(|b| b.starts_with("qt63d") || b.starts_with("qt6quick3d"));

        const QT_DEV_EXES: &[&str] = &[
            "designer.exe",
            "linguist.exe",
            "assistant.exe",
            "lupdate.exe",
            "lrelease.exe",
            "qmllint.exe",
            "qmlformat.exe",
            "qmlls.exe",
            "balsam.exe",
            "uic.exe",
            "rcc.exe",
        ];

        let is_crt_or_binding_dll = |fname: &str| -> bool {
            fname.starts_with("vcruntime")
                || fname.starts_with("msvcp")
                || fname.starts_with("concrt")
                || fname.starts_with("vccorlib")
                || fname.starts_with("ucrtbase")
                || fname.starts_with("api-ms-")
                || fname.starts_with("pyside6")
                || fname.starts_with("shiboken6")
                || fname.starts_with("python")
        };

        packed_files.retain(|pf| {
            let ap_low = pf.archive_path.to_ascii_lowercase();
            if !ap_low.contains(&fw_needle) {
                return true;
            }
            let Some(fname) = Path::new(&ap_low).file_name().and_then(|n| n.to_str()) else {
                return true;
            };
            if keep_binaries.iter().any(|pat| glob_match_ci(pat, fname))
                || keep_paths
                    .iter()
                    .any(|pat| glob_match_ci(pat, &pf.archive_path))
            {
                return true;
            }
            if QT_DEV_EXES.contains(&fname) {
                return false;
            }
            if (!has_qml
                && (ap_low.contains("/qml/")
                    || ap_low.contains("/plugins/qmltooling/")
                    || ap_low.contains("/plugins/qmlls/")))
                || (!has_multimedia && ap_low.contains("/plugins/multimedia/"))
                || (!has_sql && ap_low.contains("/plugins/sqldrivers/"))
                || (!has_designer && ap_low.contains("/plugins/designer/"))
                || (!has_pos && ap_low.contains("/plugins/position/"))
                || (!has_sensors && ap_low.contains("/plugins/sensors/"))
                || (!has_webengine
                    && (ap_low.contains("/plugins/webview/") || ap_low.contains("/resources/")))
                || ap_low.contains("/typesystems/")
                || ap_low.contains("/metatypes/")
                || ap_low.contains("/glue/")
                || ap_low.contains("/include/")
                || (!has_print && ap_low.contains("/plugins/printsupport/"))
                || (!has_tts && ap_low.contains("/plugins/texttospeech/"))
                || (!has_canbus && ap_low.contains("/plugins/canbus/"))
                || (!has_netinfo && ap_low.contains("/plugins/networkinformation/"))
                || (!has_scxml && ap_low.contains("/plugins/scxmldatamodel/"))
                || (!has_3d
                    && (ap_low.contains("/plugins/assetimporters/")
                        || ap_low.contains("/plugins/sceneparsers/")
                        || ap_low.contains("/plugins/renderers/")
                        || ap_low.contains("/plugins/geometryloaders/")))
            {
                return false;
            }
            let is_essential_plugin = (seed_mods.contains("qtpdf") || fname != "qpdf.dll")
                && ESSENTIAL_PLUGIN_DIRS.iter().any(|p| ap_low.contains(p));
            let is_prunable = fname.ends_with(".pyd")
                || (fname.ends_with(".dll")
                    && !is_crt_or_binding_dll(fname)
                    && !is_essential_plugin);
            if !is_prunable {
                return true;
            }
            kept_bins.contains(fname)
        });
    }
}

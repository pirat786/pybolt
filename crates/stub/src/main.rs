#[cfg(windows)]
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use pybolt_core::{
    apply_dedup_links, cache_root_dir, extract_and_link_layers_with_sources,
    extract_and_link_single_layer, extract_archive, extract_archive_with_options, layers_root_dir,
    patch::{apply_cache_patch, resolve_override_bundle},
    read_footer, safe_join, validate_safe_id, BundleManifest, LAST_USED_MARKER, LAYERS_MARKER,
    READY_MARKER,
};

const BOOT_SHIM_NAME: &str = "_pybolt_boot.py";
const APP_NAME_MARKER: &str = ".pybolt_app_name";
const BOOT_SHIM_SRC: &str = r#"import os, runpy, sys

app_dir = sys.argv[1]
entry = sys.argv[2]
log_path = os.environ.get("PYBOLT_CRASH_LOG", "")
log_fallback = os.environ.get("PYBOLT_CRASH_LOG_FALLBACK", "")
_crash_logged = False

def _write_crash(exc_type, exc_val, exc_tb):
    global _crash_logged
    if not log_path or _crash_logged:
        return
    _crash_logged = True
    import datetime, traceback
    saved_path = log_path
    for target in [p for p in (log_path, log_fallback) if p]:
        try:
            parent = os.path.dirname(target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(target, "a", encoding="utf-8") as f:
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"\n=== PyBolt Crash Report ({ts}) ===\n")
                f.write(f"Python: {sys.version}\n")
                f.write(f"Executable: {os.environ.get('PYBOLT_EXE_PATH', sys.executable)}\n")
                f.write(f"Bundle ID: {os.environ.get('PYBOLT_BUNDLE_ID', '')}\n")
                f.write(f"Args: {sys.argv[1:]}\n\n")
                traceback.print_exception(exc_type, exc_val, exc_tb, file=f)
            saved_path = target
            break
        except Exception:
            continue
    if os.name == "nt" and os.environ.get("PYBOLT_WINDOWED") == "1" and os.environ.get("PYBOLT_SMOKE_TEST") != "1":
        try:
            import ctypes
            msg = f"{exc_type.__name__}: {exc_val}\n\nDetails saved to:\n{saved_path}"
            ctypes.windll.user32.MessageBoxW(None, msg, "Application Error", 0x10)
        except Exception:
            pass

if log_path:
    _prev_hook = sys.excepthook
    def _hook(t, v, tb):
        if t not in (SystemExit, KeyboardInterrupt):
            _write_crash(t, v, tb)
        _prev_hook(t, v, tb)
    sys.excepthook = _hook

sys.frozen = True
sys._MEIPASS = app_dir
sys.executable = os.environ.get("PYBOLT_EXE_PATH", sys.executable)
sys.argv = [entry] + sys.argv[3:]
if app_dir not in sys.path:
    sys.path.insert(0, app_dir)

_cache_dir = os.environ.get("PYBOLT_CACHE_DIR", "")
_cold_spec = os.environ.get("PYBOLT_COLD_LAYERS", "")
if _cold_spec and _cache_dir:
    import time as _pb_time
    _cold_map = {}
    for _item in _cold_spec.split(","):
        if ":" in _item:
            _lname, _pname = _item.split(":", 1)
            _cold_map[_pname.lower()] = _lname
    if _cold_map:
        class _PyBoltColdGate:
            def find_spec(self, fullname, path=None, target=None):
                top = fullname.split(".", 1)[0].lower()
                lname = _cold_map.get(top)
                if not lname:
                    return None
                marker = os.path.join(_cache_dir, f".pybolt_layer_{lname}.ready")
                deadline = _pb_time.monotonic() + 60.0
                while not os.path.isfile(marker):
                    if _pb_time.monotonic() > deadline:
                        break
                    _pb_time.sleep(0.005)
                _cold_map.pop(top, None)
                return None
        sys.meta_path.insert(0, _PyBoltColdGate())

if _cache_dir:
    _ext_idx_path = os.path.join(_cache_dir, "runtime", "_pybolt_ext_index.json")
    if os.path.isfile(_ext_idx_path):
        try:
            import json as _pb_json
            import importlib.machinery as _pb_mach
            import importlib.util as _pb_util
            with open(_ext_idx_path, "r", encoding="utf-8") as _ef:
                _ext_idx = _pb_json.load(_ef)
            if _ext_idx:
                _rt_dir = os.path.join(_cache_dir, "runtime")
                class _PyBoltExtFinder:
                    def find_spec(self, fullname, path=None, target=None):
                        rel = _ext_idx.get(fullname)
                        if not rel:
                            return None
                        full = os.path.join(_rt_dir, rel)
                        if not os.path.isfile(full):
                            return None
                        loader = _pb_mach.ExtensionFileLoader(fullname, full)
                        return _pb_util.spec_from_file_location(fullname, full, loader=loader)
                _pf_idx = next(
                    (i for i, f in enumerate(sys.meta_path) if getattr(f, "__name__", "") == "PathFinder"),
                    len(sys.meta_path),
                )
                sys.meta_path.insert(_pf_idx, _PyBoltExtFinder())
        except Exception:
            pass

_trace_out = os.environ.get("PYBOLT_TRACE_OUT", "")
if _trace_out:
    import atexit as _pb_atexit
    _traced_paths = set()
    def _pb_audit(event, args):
        try:
            if event in ("open", "ctypes.dlopen") and args:
                p = args[0]
                if isinstance(p, (str, bytes)):
                    _traced_paths.add(os.fsdecode(p))
            elif event == "import" and args and len(args) >= 2 and args[1]:
                _traced_paths.add(str(args[1]))
        except Exception:
            pass
    sys.addaudithook(_pb_audit)
    def _pb_dump_trace():
        try:
            import json as _pb_json
            for _m in list(sys.modules.values()):
                _f = getattr(_m, "__file__", None)
                if _f:
                    _traced_paths.add(str(_f))
                _p = getattr(_m, "__path__", None)
                if _p:
                    for _pe in list(_p):
                        _traced_paths.add(str(_pe))
            if os.name == "nt":
                try:
                    import ctypes as _ct, ctypes.wintypes as _wt
                    _psapi = _ct.windll.psapi
                    _hproc = _ct.windll.kernel32.GetCurrentProcess()
                    _mods = (_wt.HMODULE * 1024)()
                    _needed = _wt.DWORD()
                    if _psapi.EnumProcessModules(_hproc, _mods, _ct.sizeof(_mods), _ct.byref(_needed)):
                        _cnt = min(_needed.value // _ct.sizeof(_wt.HMODULE), 1024)
                        _buf = _ct.create_unicode_buffer(1024)
                        for _i in range(_cnt):
                            if _psapi.GetModuleFileNameExW(_hproc, _mods[_i], _buf, 1024):
                                _traced_paths.add(_buf.value)
                except Exception:
                    pass
            elif os.path.isfile("/proc/self/maps"):
                try:
                    with open("/proc/self/maps", "r", encoding="utf-8", errors="ignore") as _mf:
                        for _line in _mf:
                            _parts = _line.strip().split(None, 5)
                            if len(_parts) == 6 and _parts[5].startswith("/"):
                                _traced_paths.add(_parts[5])
                except Exception:
                    pass
            with open(_trace_out, "w", encoding="utf-8") as _tf:
                _pb_json.dump({"paths": sorted(_traced_paths)}, _tf)
        except Exception:
            pass
    _pb_atexit.register(_pb_dump_trace)

if len(sys.argv) >= 3 and sys.argv[1] == "-c" and "multiprocessing" in sys.argv[2]:
    exec(sys.argv[2], {"__name__": "__main__"})
    sys.exit(0)
if any(a.startswith("--multiprocessing-fork") for a in sys.argv[1:]):
    import multiprocessing
    multiprocessing.freeze_support()
try:
    runpy.run_path(entry, run_name="__main__")
except SystemExit:
    raise
except KeyboardInterrupt:
    raise
except BaseException:
    _write_crash(*sys.exc_info())
    raise
"#;

fn sanitize_filename_component(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "app".to_string()
    } else {
        cleaned
    }
}

fn resolve_crash_log_path(exe_path: &Path, app_name: &str) -> PathBuf {
    let safe_app = sanitize_filename_component(app_name);
    let filename = format!("{safe_app}_error.txt");
    if let Some(dir) = exe_path.parent() {
        return dir.join(filename);
    }
    cache_root_dir().join("logs").join(filename)
}

fn fallback_crash_log_path(app_name: &str) -> PathBuf {
    let safe_app = sanitize_filename_component(app_name);
    cache_root_dir().join("logs").join(format!("{safe_app}_error.txt"))
}

fn prune_old_app_caches(root: &Path, app_name: &str, keep_bundle_id: &str) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().to_string();
        if dir_name == keep_bundle_id || dir_name.contains(".tmp.") {
            continue;
        }
        let marker_name = fs::read_to_string(path.join(APP_NAME_MARKER)).ok();
        if marker_name.as_deref().map(str::trim) == Some(app_name) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn touch_last_used(cache_dir: &Path) {
    let marker = cache_dir.join(LAST_USED_MARKER);
    if let Ok(meta) = fs::metadata(&marker) {
        if let Ok(modified) = meta.modified() {
            if modified
                .elapsed()
                .is_ok_and(|age| age < std::time::Duration::from_secs(3600))
            {
                return;
            }
        }
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = fs::write(marker, secs.to_string());
}

fn ensure_boot_shim(cache_dir: &Path, bundle_id: &str, onedir: bool) -> io::Result<PathBuf> {
    let primary = cache_dir.join(BOOT_SHIM_NAME);
    if primary.is_file() {
        return Ok(primary);
    }
    let target = if onedir {
        let fallback_dir = cache_root_dir().join("shims");
        fallback_dir.join(format!("{bundle_id}_{BOOT_SHIM_NAME}"))
    } else {
        primary.clone()
    };
    if target.is_file() {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!("py.tmp.{}", std::process::id()));
    if fs::write(&tmp, BOOT_SHIM_SRC).is_ok() {
        if fs::rename(&tmp, &target).is_err() && !target.is_file() {
            let _ = fs::remove_file(&tmp);
            fs::write(&target, BOOT_SHIM_SRC)?;
        }
        let _ = fs::remove_file(&tmp);
    } else {
        fs::write(&target, BOOT_SHIM_SRC)?;
    }
    Ok(target)
}

fn is_cache_ready(cache_dir: &Path, bundle_id: &str) -> bool {
    let marker = cache_dir.join(READY_MARKER);
    match fs::read_to_string(marker) {
        Ok(content) => content.trim() == bundle_id,
        Err(_) => false,
    }
}

fn extract_ephemeral(
    exe_path: &Path,
    exe_file: &mut File,
    payload_offset: u64,
    payload_len: u64,
    manifest: &BundleManifest,
) -> io::Result<PathBuf> {
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir().join(format!("pybolt_run_{}_{pid}", manifest.bundle_id));
    if temp_dir.exists() {
        let _ = fs::remove_dir_all(&temp_dir);
    }
    fs::create_dir_all(&temp_dir)?;
    if !manifest.layers.is_empty() {
        let res = std::thread::scope(|scope| -> io::Result<()> {
            let mut handles = Vec::with_capacity(manifest.layers.len());
            for layer in &manifest.layers {
                let exe_path = exe_path.to_path_buf();
                let target = temp_dir.clone();
                let offset = payload_offset + layer.offset;
                let len = layer.len;
                let bcj_filtered = layer.bcj_filtered;
                handles.push(scope.spawn(move || -> io::Result<()> {
                    let mut f = File::open(&exe_path)?;
                    extract_archive_with_options(&mut f, offset, len, &target, bcj_filtered)?;
                    Ok(())
                }));
            }
            for h in handles {
                h.join()
                    .map_err(|_| io::Error::other("ephemeral worker panicked"))??;
            }
            Ok(())
        });
        if let Err(err) = res {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(err);
        }
    } else if let Err(err) = extract_archive(exe_file, payload_offset, payload_len, &temp_dir) {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(err);
    }
    if !manifest.dedup_links.is_empty() {
        apply_dedup_links(&temp_dir, &manifest.dedup_links)?;
    }
    Ok(temp_dir)
}

struct AsyncColdHandle {
    cold_env: String,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn ensure_extracted_with_async(
    exe_path: &Path,
    exe_file: &mut File,
    payload_offset: u64,
    payload_len: u64,
    manifest: &BundleManifest,
) -> io::Result<(PathBuf, Option<AsyncColdHandle>)> {
    let root = cache_root_dir();
    let cache_dir = root.join(&manifest.bundle_id);

    if is_cache_ready(&cache_dir, &manifest.bundle_id) {
        return Ok((cache_dir, None));
    }

    if manifest.async_cold_layers && !manifest.layers.is_empty() {
        let hot_layers: Vec<pybolt_core::LayerDesc> = manifest
            .layers
            .iter()
            .filter(|l| l.hot)
            .cloned()
            .collect();
        let cold_layers: Vec<pybolt_core::LayerDesc> = manifest
            .layers
            .iter()
            .filter(|l| !l.hot)
            .cloned()
            .collect();
        if !hot_layers.is_empty() && !cold_layers.is_empty() {
            fs::create_dir_all(&root)?;
            let pid = std::process::id();
            let staging_dir = root.join(format!("{}.tmp.{pid}", manifest.bundle_id));
            if staging_dir.exists() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            fs::create_dir_all(&staging_dir)?;
            let layers_root = layers_root_dir();
            if let Err(err) = extract_and_link_layers_with_sources(
                exe_path,
                payload_offset,
                &hot_layers,
                &layers_root,
                &staging_dir,
                &manifest.layer_sources,
            ) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
            let _ = fs::write(staging_dir.join(".pybolt_hot_ready"), &manifest.bundle_id);
            if let Err(rename_err) = fs::rename(&staging_dir, &cache_dir) {
                if !is_cache_ready(&cache_dir, &manifest.bundle_id) {
                    let _ = fs::remove_dir_all(&cache_dir);
                    if fs::rename(&staging_dir, &cache_dir).is_err() {
                        let _ = fs::remove_dir_all(&staging_dir);
                        return Err(rename_err);
                    }
                } else {
                    let _ = fs::remove_dir_all(&staging_dir);
                }
            }

            let cold_env: String = cold_layers
                .iter()
                .filter_map(|l| {
                    l.name
                        .strip_prefix("pkg-")
                        .map(|pkg| format!("{}:{}", l.name, pkg))
                })
                .collect::<Vec<_>>()
                .join(",");

            let exe_clone = exe_path.to_path_buf();
            let cache_clone = cache_dir.clone();
            let root_clone = root.clone();
            let manifest_clone = manifest.clone();
            let handle = std::thread::spawn(move || {
                let layers_root = layers_root_dir();
                let mut all_ok = true;
                for layer in &cold_layers {
                    if extract_and_link_single_layer(
                        &exe_clone,
                        payload_offset,
                        layer,
                        &layers_root,
                        &cache_clone,
                        &manifest_clone.layer_sources,
                    )
                    .is_err()
                    {
                        all_ok = false;
                        break;
                    }
                    let _ = fs::write(
                        cache_clone.join(format!(".pybolt_layer_{}.ready", layer.name)),
                        &layer.id,
                    );
                }
                if all_ok {
                    if !manifest_clone.dedup_links.is_empty() {
                        let _ = apply_dedup_links(&cache_clone, &manifest_clone.dedup_links);
                    }
                    let _ = fs::write(cache_clone.join(READY_MARKER), &manifest_clone.bundle_id);
                    let _ = fs::write(
                        cache_clone.join(APP_NAME_MARKER),
                        &manifest_clone.app_name,
                    );
                    let layer_ids: Vec<&str> =
                        manifest_clone.layers.iter().map(|l| l.id.as_str()).collect();
                    let _ = fs::write(cache_clone.join(LAYERS_MARKER), layer_ids.join("\n"));
                    prune_old_app_caches(
                        &root_clone,
                        &manifest_clone.app_name,
                        &manifest_clone.bundle_id,
                    );
                }
            });

            return Ok((
                cache_dir,
                Some(AsyncColdHandle {
                    cold_env,
                    thread: Some(handle),
                }),
            ));
        }
    }

    fs::create_dir_all(&root)?;

    let pid = std::process::id();
    let staging_dir = root.join(format!("{}.tmp.{pid}", manifest.bundle_id));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)?;

    let extract_res = if !manifest.layers.is_empty() {
        let layers_root = layers_root_dir();
        extract_and_link_layers_with_sources(
            exe_path,
            payload_offset,
            &manifest.layers,
            &layers_root,
            &staging_dir,
            &manifest.layer_sources,
        )
        .and_then(|_| {
            if !manifest.dedup_links.is_empty() {
                apply_dedup_links(&staging_dir, &manifest.dedup_links)?;
            }
            Ok(())
        })
    } else {
        extract_archive(exe_file, payload_offset, payload_len, &staging_dir).map(|_| ())
    };

    if let Err(err) = extract_res {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    fs::write(staging_dir.join(READY_MARKER), &manifest.bundle_id)?;
    let _ = fs::write(staging_dir.join(APP_NAME_MARKER), &manifest.app_name);
    if !manifest.layers.is_empty() {
        let layer_ids: Vec<&str> = manifest.layers.iter().map(|l| l.id.as_str()).collect();
        let _ = fs::write(staging_dir.join(LAYERS_MARKER), layer_ids.join("\n"));
    }

    // Atomic rename into final cache slot; self-heal if an unready directory blocks it.
    if let Err(rename_err) = fs::rename(&staging_dir, &cache_dir) {
        if !is_cache_ready(&cache_dir, &manifest.bundle_id) {
            let _ = fs::remove_dir_all(&cache_dir);
            if fs::rename(&staging_dir, &cache_dir).is_err() {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(rename_err);
            }
            prune_old_app_caches(&root, &manifest.app_name, &manifest.bundle_id);
        } else {
            let _ = fs::remove_dir_all(&staging_dir);
        }
    } else {
        // Automatically remove older cached versions of the same app (best-effort).
        prune_old_app_caches(&root, &manifest.app_name, &manifest.bundle_id);
    }

    Ok((cache_dir, None))
}

#[cfg(windows)]
fn to_wide_null(s: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn try_run_in_process(
    runtime_dir: &Path,
    python_dll_name: &str,
    launch_args: &[std::ffi::OsString],
    python_path: &str,
    bundle_id: &str,
    exe_path: &Path,
    cache_dir: &Path,
) -> Option<i32> {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDllDirectoryW(path: *const u16) -> i32;
    }

    let dll_path = runtime_dir.join(python_dll_name);
    if !dll_path.is_file() {
        return None;
    }

    // Configure process environment before initializing CPython.
    std::env::set_var("PYTHONHOME", runtime_dir);
    std::env::set_var("PYTHONPATH", python_path);
    std::env::set_var("PYTHONNOUSERSITE", "1");
    let tcl_dir = runtime_dir.join("tcl");
    if tcl_dir.is_dir() {
        let tcl86 = tcl_dir.join("tcl8.6");
        let tk86 = tcl_dir.join("tk8.6");
        if tcl86.is_dir() {
            std::env::set_var("TCL_LIBRARY", &tcl86);
        }
        if tk86.is_dir() {
            std::env::set_var("TK_LIBRARY", &tk86);
        }
    }
    std::env::set_var("PYBOLT_BUNDLE_ID", bundle_id);
    std::env::set_var("PYBOLT_EXE_PATH", exe_path);
    std::env::set_var("PYBOLT_CACHE_DIR", cache_dir);
    std::env::set_var("PYBOLT_IN_PROCESS", "1");

    // Prepend runtime_dir and DLLs to PATH so C extensions find their dependencies.
    let dlls_dir = runtime_dir.join("DLLs");
    let current_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_path = std::ffi::OsString::new();
    new_path.push(runtime_dir.as_os_str());
    new_path.push(";");
    new_path.push(dlls_dir.as_os_str());
    if !current_path.is_empty() {
        new_path.push(";");
        new_path.push(current_path);
    }
    std::env::set_var("PATH", new_path);

    let wide_runtime = to_wide_null(runtime_dir.as_os_str());
    unsafe {
        let _ = SetDllDirectoryW(wide_runtime.as_ptr());
    }

    type PyMainFn = unsafe extern "C" fn(argc: i32, argv: *mut *mut u16) -> i32;

    let lib = unsafe { libloading::Library::new(&dll_path).ok()? };
    let py_main: libloading::Symbol<PyMainFn> = unsafe { lib.get(b"Py_Main\0").ok()? };

    // Build wide argv: [exe_path, "-s", ...launch_args, ...user_args]
    let mut args_storage: Vec<Vec<u16>> = Vec::new();
    args_storage.push(to_wide_null(exe_path.as_os_str()));
    args_storage.push(to_wide_null(OsStr::new("-s")));
    for a in launch_args {
        args_storage.push(to_wide_null(a));
    }
    for arg in std::env::args_os().skip(1) {
        args_storage.push(to_wide_null(&arg));
    }

    let mut argv_ptrs: Vec<*mut u16> = args_storage
        .iter_mut()
        .map(|s| s.as_mut_ptr())
        .collect();
    argv_ptrs.push(std::ptr::null_mut());

    let argc = (argv_ptrs.len() - 1) as i32;
    let exit_code = unsafe { py_main(argc, argv_ptrs.as_mut_ptr()) };
    std::mem::forget(lib);
    Some(exit_code)
}

#[cfg(windows)]
mod win_splash {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::mpsc;

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: *mut c_void,
        f_erase: i32,
        rc_paint: [i32; 4],
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: [i32; 2],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn FindResourceW(hmod: *mut c_void, name: *const u16, rtype: *const u16) -> *mut c_void;
        fn LoadResource(hmod: *mut c_void, res: *mut c_void) -> *mut c_void;
        fn LockResource(res_data: *mut c_void) -> *const u8;
        fn SizeofResource(hmod: *mut c_void, res: *mut c_void) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(wc: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            cls: *const u16,
            title: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            inst: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn GetSystemMetrics(idx: i32) -> i32;
        fn GetMessageW(msg: *mut Msg, hwnd: *mut c_void, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, w: usize, l: isize) -> isize;
        fn PostMessageW(hwnd: *mut c_void, msg: u32, w: usize, l: isize) -> i32;
        fn PostQuitMessage(code: i32);
        fn DestroyWindow(hwnd: *mut c_void) -> i32;
        fn BeginPaint(hwnd: *mut c_void, ps: *mut PaintStruct) -> *mut c_void;
        fn EndPaint(hwnd: *mut c_void, ps: *const PaintStruct) -> i32;
        fn LoadImageW(
            inst: *mut c_void,
            name: *const u16,
            itype: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> *mut c_void;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(obj: *mut c_void, size: i32, buf: *mut c_void) -> i32;
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn BitBlt(
            dst: *mut c_void,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            src: *mut c_void,
            sx: i32,
            sy: i32,
            rop: u32,
        ) -> i32;
        fn DeleteDC(hdc: *mut c_void) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
    }

    static SPLASH_HBITMAP: AtomicIsize = AtomicIsize::new(0);
    static SPLASH_W: AtomicIsize = AtomicIsize::new(0);
    static SPLASH_H: AtomicIsize = AtomicIsize::new(0);

    const WM_DESTROY: u32 = 0x0002;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const SRCCOPY: u32 = 0x00CC_0020;

    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_PAINT => {
                let mut ps = std::mem::zeroed::<PaintStruct>();
                let hdc = BeginPaint(hwnd, &mut ps);
                let hbmp = SPLASH_HBITMAP.load(Ordering::Acquire) as *mut c_void;
                if !hbmp.is_null() {
                    let mem_dc = CreateCompatibleDC(hdc);
                    let old = SelectObject(mem_dc, hbmp);
                    let w = SPLASH_W.load(Ordering::Relaxed) as i32;
                    let h = SPLASH_H.load(Ordering::Relaxed) as i32;
                    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    SelectObject(mem_dc, old);
                    DeleteDC(mem_dc);
                }
                EndPaint(hwnd, &ps);
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    pub struct SplashHandle {
        hwnd: isize,
        bmp_path: PathBuf,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl SplashHandle {
        pub fn try_show() -> Option<Self> {
            unsafe {
                let hmod = GetModuleHandleW(std::ptr::null());
                let res = FindResourceW(hmod, 101usize as *const u16, 10usize as *const u16);
                if res.is_null() {
                    return None;
                }
                let loaded = LoadResource(hmod, res);
                if loaded.is_null() {
                    return None;
                }
                let ptr = LockResource(loaded);
                let size = SizeofResource(hmod, res) as usize;
                if ptr.is_null() || size == 0 {
                    return None;
                }
                let bytes = std::slice::from_raw_parts(ptr, size);
                let bmp_path = std::env::temp_dir()
                    .join(format!("pybolt_splash_{}.bmp", std::process::id()));
                if fs::write(&bmp_path, bytes).is_err() {
                    return None;
                }

                let wide_bmp = to_wide_null(bmp_path.as_os_str());
                let hbmp = LoadImageW(
                    std::ptr::null_mut(),
                    wide_bmp.as_ptr(),
                    0,
                    0,
                    0,
                    0x0010,
                );
                if hbmp.is_null() {
                    let _ = fs::remove_file(&bmp_path);
                    return None;
                }

                let mut bm = std::mem::zeroed::<Bitmap>();
                if GetObjectW(hbmp, std::mem::size_of::<Bitmap>() as i32, &mut bm as *mut _ as *mut c_void) == 0 {
                    DeleteObject(hbmp);
                    let _ = fs::remove_file(&bmp_path);
                    return None;
                }
                let w = bm.bm_width.max(1);
                let h = bm.bm_height.max(1);
                SPLASH_HBITMAP.store(hbmp as isize, Ordering::Release);
                SPLASH_W.store(w as isize, Ordering::Relaxed);
                SPLASH_H.store(h as isize, Ordering::Relaxed);

                let (tx, rx) = mpsc::sync_channel::<isize>(1);
                let hmod_addr = hmod as usize;
                let thread = std::thread::spawn(move || {
                    let hmod = hmod_addr as *mut c_void;
                    let cls = to_wide_null(OsStr::new("PyBoltSplash"));
                    let title = to_wide_null(OsStr::new("Loading"));
                    let wc = WndClassW {
                        style: 0,
                        lpfn_wnd_proc: wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hmod,
                        h_icon: std::ptr::null_mut(),
                        h_cursor: std::ptr::null_mut(),
                        hbr_background: std::ptr::null_mut(),
                        lpsz_menu_name: std::ptr::null(),
                        lpsz_class_name: cls.as_ptr(),
                    };
                    RegisterClassW(&wc);
                    let sw = GetSystemMetrics(0);
                    let sh = GetSystemMetrics(1);
                    let x = (sw - w) / 2;
                    let y = (sh - h) / 2;
                    let hwnd = CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                        cls.as_ptr(),
                        title.as_ptr(),
                        WS_POPUP | WS_VISIBLE,
                        x,
                        y,
                        w,
                        h,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        hmod,
                        std::ptr::null_mut(),
                    );
                    let _ = tx.send(hwnd as isize);
                    if hwnd.is_null() {
                        return;
                    }
                    let mut msg = std::mem::zeroed::<Msg>();
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                });

                let hwnd = rx.recv().unwrap_or(0);
                if hwnd == 0 {
                    let _ = thread.join();
                    let old = SPLASH_HBITMAP.swap(0, Ordering::AcqRel);
                    if old != 0 {
                        DeleteObject(old as *mut c_void);
                    }
                    let _ = fs::remove_file(&bmp_path);
                    return None;
                }

                Some(Self {
                    hwnd,
                    bmp_path,
                    thread: Some(thread),
                })
            }
        }

        pub fn close(&mut self) {
            if self.hwnd != 0 {
                unsafe {
                    PostMessageW(self.hwnd as *mut c_void, WM_CLOSE, 0, 0);
                }
                self.hwnd = 0;
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            let old = SPLASH_HBITMAP.swap(0, Ordering::AcqRel);
            if old != 0 {
                unsafe {
                    DeleteObject(old as *mut c_void);
                }
            }
            let _ = fs::remove_file(&self.bmp_path);
        }
    }

    impl Drop for SplashHandle {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(unix)]
fn try_run_in_process(
    runtime_dir: &Path,
    python_dll_name: &str,
    launch_args: &[std::ffi::OsString],
    python_path: &str,
    bundle_id: &str,
    exe_path: &Path,
    cache_dir: &Path,
) -> Option<i32> {
    use std::os::unix::ffi::OsStrExt;

    let dll_path = runtime_dir.join(python_dll_name);
    if !dll_path.is_file() {
        return None;
    }

    std::env::set_var("PYTHONHOME", runtime_dir);
    std::env::set_var("PYTHONPATH", python_path);
    std::env::set_var("PYTHONNOUSERSITE", "1");
    std::env::set_var("PYBOLT_BUNDLE_ID", bundle_id);
    std::env::set_var("PYBOLT_EXE_PATH", exe_path);
    std::env::set_var("PYBOLT_CACHE_DIR", cache_dir);
    std::env::set_var("PYBOLT_IN_PROCESS", "1");

    let lib_path = runtime_dir.join("lib");
    let existing = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
    let joined = if existing.is_empty() {
        lib_path.display().to_string()
    } else {
        format!("{}:{existing}", lib_path.display())
    };
    std::env::set_var("LD_LIBRARY_PATH", &joined);
    #[cfg(target_os = "macos")]
    std::env::set_var("DYLD_LIBRARY_PATH", &joined);

    type PyBytesMainFn = unsafe extern "C" fn(argc: i32, argv: *mut *mut std::ffi::c_char) -> i32;

    // RTLD_NOW | RTLD_GLOBAL so Python C extensions can resolve Py* symbols from libpython.
    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: i32 = 2 | 0x8;
    #[cfg(not(target_os = "macos"))]
    const RTLD_FLAGS: i32 = 2 | 0x100;

    let lib = unsafe {
        libloading::os::unix::Library::open(Some(&dll_path), RTLD_FLAGS).ok()?
    };
    let py_main: libloading::os::unix::Symbol<PyBytesMainFn> =
        unsafe { lib.get(b"Py_BytesMain\0").ok()? };

    let mut args_storage: Vec<Vec<u8>> = Vec::new();
    let mut push_c_bytes = |b: &[u8]| -> Option<()> {
        if b.contains(&0) {
            return None;
        }
        let mut v = Vec::with_capacity(b.len() + 1);
        v.extend_from_slice(b);
        v.push(0);
        args_storage.push(v);
        Some(())
    };
    push_c_bytes(exe_path.as_os_str().as_bytes())?;
    push_c_bytes(b"-s")?;
    for a in launch_args {
        push_c_bytes(a.as_bytes())?;
    }
    for arg in std::env::args_os().skip(1) {
        push_c_bytes(arg.as_bytes())?;
    }

    let mut argv_ptrs: Vec<*mut std::ffi::c_char> = args_storage
        .iter_mut()
        .map(|s| s.as_mut_ptr() as *mut std::ffi::c_char)
        .collect();
    argv_ptrs.push(std::ptr::null_mut());

    let argc = (argv_ptrs.len() - 1) as i32;
    let exit_code = unsafe { py_main(argc, argv_ptrs.as_mut_ptr()) };
    std::mem::forget(lib);
    Some(exit_code)
}

fn run_subprocess(
    runtime_dir: &Path,
    manifest: &BundleManifest,
    launch_args: &[std::ffi::OsString],
    python_path: &str,
    exe_path: &Path,
    cache_dir: &Path,
) -> Result<i32, Box<dyn std::error::Error>> {
    let python_rel = if manifest.windowed {
        manifest
            .python_gui_exe
            .as_deref()
            .unwrap_or(&manifest.python_exe)
    } else {
        &manifest.python_exe
    };
    let python_exe = runtime_dir.join(python_rel);

    let mut cmd = Command::new(&python_exe);
    cmd.arg("-s")
        .args(launch_args)
        .args(std::env::args_os().skip(1))
        .env("PYTHONHOME", runtime_dir)
        .env("PYTHONPATH", python_path)
        .env("PYTHONNOUSERSITE", "1")
        .env("PYBOLT_BUNDLE_ID", &manifest.bundle_id)
        .env("PYBOLT_EXE_PATH", exe_path)
        .env("PYBOLT_CACHE_DIR", cache_dir)
        .env("PYBOLT_IN_PROCESS", "0");

    let tcl_dir = runtime_dir.join("tcl");
    if tcl_dir.is_dir() {
        let tcl86 = tcl_dir.join("tcl8.6");
        let tk86 = tcl_dir.join("tk8.6");
        if tcl86.is_dir() {
            cmd.env("TCL_LIBRARY", &tcl86);
        }
        if tk86.is_dir() {
            cmd.env("TK_LIBRARY", &tk86);
        }
    }

    #[cfg(unix)]
    {
        let lib_path = runtime_dir.join("lib");
        let existing = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
        let joined = if existing.is_empty() {
            lib_path.display().to_string()
        } else {
            format!("{}:{existing}", lib_path.display())
        };
        cmd.env("LD_LIBRARY_PATH", &joined);
        #[cfg(target_os = "macos")]
        cmd.env("DYLD_LIBRARY_PATH", &joined);
    }

    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let mut raw_args = std::env::args_os().skip(1);
    if let Some(first) = raw_args.next() {
        if first == "--pybolt-apply-patch" {
            let patch_arg = raw_args
                .next()
                .ok_or("Missing path after --pybolt-apply-patch")?;
            let new_id = apply_cache_patch(&exe_path, Path::new(&patch_arg))?;
            println!("Applied PyBolt hot-patch -> bundle_id {new_id}");
            return Ok(0);
        }
    }

    let mut exe_file = File::open(&exe_path)?;

    let mut footer = read_footer(&mut exe_file)?.ok_or(
        "This executable is the PyBolt stub without an embedded bundle. Build an app with `pybolt build`.",
    )?;
    validate_safe_id(&footer.manifest.bundle_id)?;

    let mut async_cold_handle: Option<AsyncColdHandle> = None;
    let ephemeral = !footer.manifest.persist_cache;
    let cache_dir = if footer.manifest.onedir {
        exe_path
            .parent()
            .ok_or("Executable has no parent directory")?
            .to_path_buf()
    } else if ephemeral {
        extract_ephemeral(
            &exe_path,
            &mut exe_file,
            footer.payload_offset,
            footer.payload_len,
            &footer.manifest,
        )?
    } else if let Some((override_dir, override_manifest)) = resolve_override_bundle(&footer.manifest) {
        footer.manifest = override_manifest;
        touch_last_used(&override_dir);
        override_dir
    } else {
        #[cfg(windows)]
        let mut _splash = {
            let target_cache = cache_root_dir().join(&footer.manifest.bundle_id);
            let is_smoke = std::env::var("PYBOLT_SMOKE_TEST").ok().as_deref() == Some("1");
            if !is_smoke && !is_cache_ready(&target_cache, &footer.manifest.bundle_id) {
                win_splash::SplashHandle::try_show()
            } else {
                None
            }
        };
        let (dir, handle) = ensure_extracted_with_async(
            &exe_path,
            &mut exe_file,
            footer.payload_offset,
            footer.payload_len,
            &footer.manifest,
        )?;
        async_cold_handle = handle;
        #[cfg(windows)]
        if let Some(ref mut sp) = _splash {
            sp.close();
        }
        touch_last_used(&dir);
        dir
    };

    if let Some(ref h) = async_cold_handle {
        if !h.cold_env.is_empty() {
            std::env::set_var("PYBOLT_COLD_LAYERS", &h.cold_env);
        }
    }

    if footer.manifest.crash_log {
        let log_path = resolve_crash_log_path(&exe_path, &footer.manifest.app_name);
        let fallback_path = fallback_crash_log_path(&footer.manifest.app_name);
        std::env::set_var("PYBOLT_CRASH_LOG", &log_path);
        std::env::set_var("PYBOLT_CRASH_LOG_FALLBACK", &fallback_path);
        std::env::set_var(
            "PYBOLT_WINDOWED",
            if footer.manifest.windowed { "1" } else { "0" },
        );
    }

    let runtime_dir = safe_join(&cache_dir, &footer.manifest.runtime_dir)?;
    let app_dir = safe_join(&cache_dir, &footer.manifest.app_dir)?;
    let entry_script = safe_join(&app_dir, &footer.manifest.entry_script)?;

    let lib_dir = if cfg!(windows) {
        runtime_dir.join("Lib")
    } else {
        // On Linux/macOS stdlib sits in runtime/lib/python3.X
        let unix_lib = runtime_dir.join("lib");
        fs::read_dir(&unix_lib)
            .ok()
            .and_then(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .find(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .map(|n| n.starts_with("python3"))
                                .unwrap_or(false)
                    })
            })
            .unwrap_or(unix_lib)
    };
    let site_packages = lib_dir.join("site-packages");
    let sep = if cfg!(windows) { ";" } else { ":" };
    let mut path_parts: Vec<String> = vec![app_dir.display().to_string()];
    if footer.manifest.stdlib_zip {
        path_parts.push(runtime_dir.join("stdlib.zip").display().to_string());
    }
    path_parts.push(lib_dir.display().to_string());
    if footer.manifest.deps_zip {
        path_parts.push(runtime_dir.join("deps.zip").display().to_string());
    }
    path_parts.push(site_packages.display().to_string());
    let python_path = path_parts.join(sep);

    let launch_args: Vec<std::ffi::OsString> = if footer.manifest.frozen_shim {
        let shim_path = ensure_boot_shim(&cache_dir, &footer.manifest.bundle_id, footer.manifest.onedir)?;
        vec![
            shim_path.into_os_string(),
            app_dir.clone().into_os_string(),
            entry_script.into_os_string(),
        ]
    } else {
        vec![entry_script.into_os_string()]
    };

    let result = if !footer.manifest.use_subprocess {
        if let Some(dll_name) = footer.manifest.python_dll.as_deref() {
            if let Some(code) = try_run_in_process(
                &runtime_dir,
                dll_name,
                &launch_args,
                &python_path,
                &footer.manifest.bundle_id,
                &exe_path,
                &cache_dir,
            ) {
                Ok(code)
            } else {
                run_subprocess(
                    &runtime_dir,
                    &footer.manifest,
                    &launch_args,
                    &python_path,
                    &exe_path,
                    &cache_dir,
                )
            }
        } else {
            run_subprocess(
                &runtime_dir,
                &footer.manifest,
                &launch_args,
                &python_path,
                &exe_path,
                &cache_dir,
            )
        }
    } else {
        run_subprocess(
            &runtime_dir,
            &footer.manifest,
            &launch_args,
            &python_path,
            &exe_path,
            &cache_dir,
        )
    };

    if let Some(mut h) = async_cold_handle {
        if let Some(t) = h.thread.take() {
            let _ = t.join();
        }
    }

    if ephemeral && !footer.manifest.onedir {
        let _ = fs::remove_dir_all(&cache_dir);
    }

    result
}

#[cfg(windows)]
fn show_error_dialog(message: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut std::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }
    let text = to_wide_null(OsStr::new(message));
    let caption = to_wide_null(OsStr::new("Application Error"));
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 0x10);
    }
}

fn append_crash_log(path: &Path, message: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{message}");
    }
}

fn main() {
    match run() {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(err) => {
            let mut is_windowed = std::env::var("PYBOLT_WINDOWED").ok().as_deref() == Some("1");
            let mut log_target: Option<PathBuf> = std::env::var("PYBOLT_CRASH_LOG")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);

            if log_target.is_none() || !is_windowed {
                if let Ok(exe_path) = std::env::current_exe() {
                    if let Ok(mut f) = File::open(&exe_path) {
                        if let Ok(Some(footer)) = read_footer(&mut f) {
                            if footer.manifest.windowed {
                                is_windowed = true;
                            }
                            if log_target.is_none() && footer.manifest.crash_log {
                                log_target = Some(resolve_crash_log_path(
                                    &exe_path,
                                    &footer.manifest.app_name,
                                ));
                            }
                        }
                    }
                }
            }

            let err_msg = format!("PyBolt startup error: {err}");
            if let Some(ref p) = log_target {
                append_crash_log(p, &err_msg);
            }
            #[cfg(not(windows))]
            let _ = is_windowed;
            #[cfg(windows)]
            if is_windowed
                && std::env::var("PYBOLT_SMOKE_TEST").ok().as_deref() != Some("1")
            {
                let dialog_msg = if let Some(ref p) = log_target {
                    format!("{err_msg}\n\nDetails saved to:\n{}", p.display())
                } else {
                    err_msg.clone()
                };
                show_error_dialog(&dialog_msg);
            }
            eprintln!("pybolt-stub error: {err}");
            std::process::exit(1);
        }
    }
}

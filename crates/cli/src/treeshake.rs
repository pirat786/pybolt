use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// Python AST + importlib tracer that finds all reachable stdlib and third-party
/// top-level packages / modules from the given entry script and local sources.
const TRACER_SCRIPT: &str = r#"
import ast
import importlib.util
import json
import os
import sys

payload = json.loads(sys.stdin.read())
app_root = os.path.abspath(payload["app_root"])
entry = os.path.abspath(payload["entry"])
hidden = payload.get("hidden_imports", [])
excludes = set(p.split(".")[0] for p in payload.get("excludes", []))

if app_root not in sys.path:
    sys.path.insert(0, app_root)
src_dir = os.path.join(app_root, "src")
if os.path.isdir(src_dir) and src_dir not in sys.path:
    sys.path.insert(1, src_dir)

# Core stdlib modules required by CPython itself and common dynamic imports.
core_stdlib = {
    "abc", "codecs", "collections", "copyreg", "encodings", "enum", "errno",
    "functools", "genericpath", "heapq", "io", "itertools", "keyword",
    "linecache", "locale", "ntpath", "operator", "os", "posixpath", "re",
    "reprlib", "site", "sre_compile", "sre_constants", "sre_parse", "stat",
    "string", "threading", "token", "tokenize", "traceback", "types", "typing",
    "warnings", "weakref", "zipimport", "importlib", "_collections_abc",
    "_sitebuiltins", "_weakrefset", "contextlib", "signal", "json", "struct",
    "dataclasses", "pathlib", "subprocess", "tempfile", "shutil", "glob",
    "fnmatch", "logging", "platform", "ctypes", "hashlib", "base64", "zlib",
    "bz2", "lzma", "gzip", "tarfile", "zipfile", "datetime", "time", "math",
    "random", "urllib", "http", "email", "socket", "ssl", "select", "selectors",
    "queue", "copy", "pickle", "textwrap", "ast", "inspect", "bisect", "array",
    "binascii", "decimal", "fractions", "numbers", "unicodedata", "stringprep",
    "codecs", "utf_8", "latin_1", "cp1251", "cp1252", "mbcs", "ascii",
    "pkgutil", "mimetypes", "colorsys", "shlex", "csv", "xml", "html",
    "configparser", "uuid", "pprint", "atexit", "concurrent", "multiprocessing",
    "difflib", "calendar", "getpass", "ipaddress", "hmac", "secrets", "argparse",
    "__future__", "sysconfig", "_sysconfigdata", "weakref", "contextvars",
    "asyncio", "decimal", "gc", "builtins", "marshal", "runpy", "codecs",
}

qt_modules = {"PyQt6": set(), "PySide6": set()}

def _is_type_checking_guard(test):
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False

def _is_optional_import_try(node):
    for handler in node.handlers:
        if handler.type is None:
            return True
        if isinstance(handler.type, ast.Name) and handler.type.id in ("ImportError", "ModuleNotFoundError", "Exception"):
            return True
        if isinstance(handler.type, ast.Tuple):
            for elt in handler.type.elts:
                if isinstance(elt, ast.Name) and elt.id in ("ImportError", "ModuleNotFoundError", "Exception"):
                    return True
    return False

def _visit_stmt_list(stmts, found, skip_optional, top_level_only=False):
    for node in stmts:
        if top_level_only and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                found.add(parts[0])
                if parts[0] in qt_modules and len(parts) > 1:
                    qt_modules[parts[0]].add(parts[1])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                parts = node.module.split(".")
                found.add(parts[0])
                if parts[0] in qt_modules:
                    if len(parts) > 1:
                        qt_modules[parts[0]].add(parts[1])
                    else:
                        for alias in node.names:
                            if alias.name != "*":
                                qt_modules[parts[0]].add(alias.name.split(".")[0])
        elif isinstance(node, ast.If):
            if _is_type_checking_guard(node.test):
                _visit_stmt_list(node.orelse, found, skip_optional, top_level_only)
            else:
                _visit_stmt_list(node.body, found, skip_optional, top_level_only)
                _visit_stmt_list(node.orelse, found, skip_optional, top_level_only)
        elif isinstance(node, ast.Try):
            if skip_optional and _is_optional_import_try(node):
                _visit_stmt_list(node.orelse, found, skip_optional, top_level_only)
                _visit_stmt_list(node.finalbody, found, skip_optional, top_level_only)
            else:
                _visit_stmt_list(node.body, found, skip_optional, top_level_only)
                for h in node.handlers:
                    _visit_stmt_list(h.body, found, skip_optional, top_level_only)
                _visit_stmt_list(node.orelse, found, skip_optional, top_level_only)
                _visit_stmt_list(node.finalbody, found, skip_optional, top_level_only)
        else:
            for attr in ("body", "orelse", "finalbody"):
                sub = getattr(node, attr, None)
                if isinstance(sub, list):
                    _visit_stmt_list(sub, found, skip_optional, top_level_only)

def extract_imports(py_path, skip_optional=False, top_level_only=False):
    found = set()
    try:
        with open(py_path, "rb") as f:
            tree = ast.parse(f.read(), filename=py_path)
    except Exception:
        return found
    _visit_stmt_list(tree.body, found, skip_optional, top_level_only)
    return found

import re as _re
_pkg_to_dists = {}
_dist_to_pkgs = {}
try:
    import importlib.metadata as _ilm_init
    _pkg_to_dists = _ilm_init.packages_distributions()
    for _pkg, _dists in _pkg_to_dists.items():
        for _d in _dists:
            _dist_to_pkgs.setdefault(_d.lower().replace("-", "_"), set()).add(_pkg)
except Exception:
    _ilm_init = None

_packaging_Marker = None
try:
    from packaging.markers import Marker as _packaging_Marker
except Exception:
    pass

def _marker_matches_current_env(marker):
    if _packaging_Marker is not None:
        try:
            return bool(_packaging_Marker(marker).evaluate())
        except Exception:
            pass
    m = marker.replace("'", '"').replace(" ", "").lower()
    if "extra==" in m or "extra!=" in m:
        return False
    cur_plat = sys.platform.lower()
    if "sys_platform==" in m:
        if f'sys_platform=="{cur_plat}"' not in m:
            return False
    if f'sys_platform!="{cur_plat}"' in m:
        return False
    cur_os = os.name.lower()
    if "os_name==" in m and f'os_name=="{cur_os}"' not in m:
        return False
    if f'os_name!="{cur_os}"' in m:
        return False
    return True

def _required_modules_for_pkg(mod_name):
    deps = set()
    if _ilm_init is None:
        return deps
    dists = _pkg_to_dists.get(mod_name) or _pkg_to_dists.get(mod_name.replace("-", "_")) or []
    for dist_name in dists:
        try:
            reqs = _ilm_init.requires(dist_name) or []
        except Exception:
            reqs = []
        for req in reqs:
            if ";" in req:
                req_part, marker = req.split(";", 1)
                if not _marker_matches_current_env(marker):
                    continue
            else:
                req_part = req
            dep_dist = _re.split(r"[<>=!~;\[\s]", req_part.strip(), 1)[0].strip()
            if not dep_dist:
                continue
            dep_norm = dep_dist.lower().replace("-", "_")
            mapped = _dist_to_pkgs.get(dep_norm)
            if mapped:
                deps.update(mapped)
            else:
                deps.add(dep_dist.replace("-", "_"))
    return deps

# Trace starting from the entry script (avoids pulling Docs/, scripts/, benchmark.py, etc.).
roots = set(core_stdlib)
roots.update(m.split(".")[0] for m in hidden if m)
if os.path.isfile(entry):
    roots.update(extract_imports(entry, skip_optional=False))

base_prefix = os.path.normcase(os.path.abspath(sys.base_prefix))
import sysconfig
lib_dir_raw = os.path.abspath(sysconfig.get_paths().get("stdlib", os.path.join(base_prefix, "Lib")))
lib_dir = os.path.normcase(lib_dir_raw)
site_packages_dir = sysconfig.get_paths().get("purelib", os.path.join(sys.prefix, "Lib", "site-packages"))
site_packages_norm = os.path.normcase(os.path.abspath(site_packages_dir))
app_root_norm = os.path.normcase(app_root)

stdlib_items = set()
site_packages_items = set()
visited = set()
visited_local_dirs = set()
queue = list(roots - excludes)

def _walk_local_dir(pkg_dir):
    if pkg_dir in visited_local_dirs:
        return
    visited_local_dirs.add(pkg_dir)
    for r_dir, r_dirs, r_files in os.walk(pkg_dir):
        r_dirs[:] = [d for d in r_dirs if d not in ("__pycache__", "tests", "test")]
        for rf in r_files:
            if rf.endswith(".py"):
                for dep in extract_imports(os.path.join(r_dir, rf), skip_optional=False):
                    if dep not in visited:
                        queue.append(dep)

while queue:
    name = queue.pop()
    if not name or name in visited or name in excludes or name in sys.builtin_module_names:
        continue
    visited.add(name)
    try:
        spec = importlib.util.find_spec(name)
    except Exception:
        continue
    if spec is None:
        continue
    # Handle PEP 420 namespace packages (spec.origin is None, submodule_search_locations is set).
    if not spec.origin:
        locs = getattr(spec, "submodule_search_locations", None) or []
        for loc in locs:
            loc_abs = os.path.abspath(loc)
            if os.path.normcase(loc_abs).startswith(app_root_norm + os.sep):
                _walk_local_dir(loc_abs)
        continue
    if spec.origin in ("built-in", "frozen"):
        continue
    origin_abs = os.path.abspath(spec.origin)
    origin_nc = os.path.normcase(origin_abs)
    # Local project module/package: trace its imports without walking unrelated repo folders.
    if origin_nc.startswith(app_root_norm + os.sep):
        if os.path.basename(origin_abs) == "__init__.py":
            _walk_local_dir(os.path.dirname(origin_abs))
        elif origin_abs.endswith(".py") and os.path.isfile(origin_abs):
            for dep in extract_imports(origin_abs, skip_optional=False):
                if dep not in visited:
                    queue.append(dep)
        continue
    # Check if inside site-packages.
    if origin_nc.startswith(site_packages_norm + os.sep):
        rel = os.path.relpath(origin_abs, site_packages_dir)
        top = rel.split(os.sep)[0]
        if top not in site_packages_items:
            site_packages_items.add(top)
            for dep in _required_modules_for_pkg(name) | _required_modules_for_pkg(top):
                if dep not in visited:
                    queue.append(dep)
            # Parse package entry file at top-level only (catches packages without Requires-Dist metadata).
            pkg_root = os.path.join(site_packages_dir, top)
            entry_py = pkg_root if (os.path.isfile(pkg_root) and pkg_root.endswith(".py")) else os.path.join(pkg_root, "__init__.py")
            if os.path.isfile(entry_py):
                for dep in extract_imports(entry_py, skip_optional=True, top_level_only=True):
                    if dep not in visited:
                        queue.append(dep)
        continue
    # Check if inside stdlib Lib/.
    if origin_nc.startswith(lib_dir + os.sep):
        rel = os.path.relpath(origin_abs, lib_dir_raw)
        top = rel.split(os.sep)[0]
        stdlib_items.add(top)
        if origin_abs.endswith(".py") and os.path.isfile(origin_abs):
            for dep in extract_imports(origin_abs, skip_optional=False):
                if dep not in visited:
                    queue.append(dep)

# Always include site-packages helper directories like *.libs and *.dist-info
# (needed by importlib.metadata.version(...) and RECORD-based discovery).
sp_root = site_packages_dir
if os.path.isdir(sp_root):
    selected_lower = {os.path.splitext(x)[0].lower() for x in site_packages_items}
    selected_norm = {s.replace("-", "_") for s in selected_lower}
    excludes_lower = {e.lower().replace("-", "_") for e in excludes}
    selected_dists = set(selected_lower)
    selected_dists.update(selected_norm)
    for mod_name in list(selected_lower) + list(visited):
        if mod_name in _pkg_to_dists:
            for dist_name in _pkg_to_dists[mod_name]:
                d_norm = dist_name.lower().replace("-", "_")
                if d_norm not in excludes_lower:
                    selected_dists.add(d_norm)

    for entry_name in os.listdir(sp_root):
        low = entry_name.lower()
        if low.endswith(".libs"):
            prefix = low[:-5].replace("-", "_")
            if prefix in selected_norm and prefix not in excludes_lower:
                site_packages_items.add(entry_name)
        elif low.endswith(".dist-info"):
            dist_pkg = low.split("-")[0].replace("-", "_")
            if dist_pkg in selected_dists and dist_pkg not in excludes_lower:
                site_packages_items.add(entry_name)
                # Parse RECORD to capture top-level C extensions / helper binaries (e.g. _cffi_backend.pyd) and *.libs.
                record_path = os.path.join(sp_root, entry_name, "RECORD")
                if os.path.isfile(record_path):
                    try:
                        with open(record_path, "r", encoding="utf-8", errors="ignore") as rf:
                            for line in rf:
                                rel_item = line.split(",", 1)[0].replace("\\", "/")
                                if not rel_item or rel_item.startswith(".."):
                                    continue
                                if "/" in rel_item:
                                    top_item = rel_item.split("/", 1)[0]
                                    if (
                                        top_item
                                        and not top_item.endswith(".dist-info")
                                        and top_item.lower().endswith(".libs")
                                        and top_item[:-5].lower().replace("-", "_") not in excludes_lower
                                        and os.path.exists(os.path.join(sp_root, top_item))
                                    ):
                                        site_packages_items.add(top_item)
                                else:
                                    low_item = rel_item.lower()
                                    if (
                                        low_item.endswith((".pyd", ".dll", ".so", ".dylib"))
                                        and rel_item.split(".")[0].lower() not in excludes_lower
                                        and os.path.exists(os.path.join(sp_root, rel_item))
                                    ):
                                        site_packages_items.add(rel_item)
                    except Exception:
                        pass
        elif low.endswith((".pyd", ".dll", ".so", ".dylib")) and any(low.lstrip("_").startswith(s) for s in selected_lower):
            if os.path.splitext(low)[0] not in excludes_lower:
                site_packages_items.add(entry_name)

print(json.dumps({
    "stdlib": sorted(stdlib_items),
    "site_packages": sorted(site_packages_items),
    "qt_modules": {k: sorted(v) for k, v in qt_modules.items() if v},
}))
"#;

#[derive(Debug, Deserialize)]
struct TraceResult {
    stdlib: Vec<String>,
    site_packages: Vec<String>,
    #[serde(default)]
    qt_modules: HashMap<String, Vec<String>>,
}

pub struct TreeShakePlan {
    pub stdlib_entries: HashSet<String>,
    pub site_packages_entries: HashSet<String>,
    pub qt_modules: HashMap<String, HashSet<String>>,
}

pub fn trace_imports(
    python_exe: &Path,
    entry: &Path,
    hidden_imports: &[String],
    excludes: &[String],
) -> Result<TreeShakePlan> {
    let app_root = entry
        .parent()
        .context("Entry script has no parent directory")?;

    let input_json = serde_json::json!({
        "app_root": app_root.to_string_lossy(),
        "entry": entry.to_string_lossy(),
        "hidden_imports": hidden_imports,
        "excludes": excludes,
    });

    let mut child = Command::new(python_exe)
        .args(["-c", TRACER_SCRIPT])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("Failed to spawn Python import tracer")?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(input_json.to_string().as_bytes())?;
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("Python import tracer failed: {stderr}");
    }

    let parsed: TraceResult = serde_json::from_slice(&output.stdout)
        .context("Failed to parse JSON output from Python import tracer")?;

    Ok(TreeShakePlan {
        stdlib_entries: parsed.stdlib.into_iter().collect(),
        site_packages_entries: parsed.site_packages.into_iter().collect(),
        qt_modules: parsed
            .qt_modules
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
    })
}

/// Zero-allocation wildcard matcher supporting `*` and `?` (ASCII case-insensitive).
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_match_ci_works() {
        assert!(glob_match_ci("opencv_videoio_ffmpeg*.dll", "opencv_videoio_ffmpeg4110_64.DLL"));
        assert!(glob_match_ci("*/PyQt6/Qt6/qml", "Lib/site-packages/PyQt6/Qt6/qml"));
        assert!(glob_match_ci("qt6?.dll", "qt6a.dll"));
        assert!(!glob_match_ci("qt6?.dll", "qt6ab.dll"));
    }
}

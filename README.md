# PyBolt

**[Русская версия (README.ru.md)](README.ru.md)**

Fast Rust-based Python-to-EXE bundler with a **layered `PYBOLT02` archive**, parallel `zstd` extraction, shared NTFS hardlink layer cache, precompiled `stdlib.zip` (`--pyc`), AST + PE Import Table tree-shaking, Windows PE resources (`.ico`, `VS_VERSIONINFO`, `longPathAware`, `PerMonitorV2` DPI, UAC manifest), `sys.frozen` / `sys._MEIPASS` compatibility shim, crash logging, and in-process CPython execution (`python3X.dll`).

## Why PyBolt?

Traditional `--onefile` bundlers pack everything into a single archive and unpack it into `%TEMP%` on **every** launch. PyBolt splits a bundle into **content-addressed layers**:
- `runtime` — CPython DLL, core binaries, `tcl/` (auto-included when `tkinter` is used), and `stdlib.zip`.
- `pkg-<name>` — separate layers automatically created for any package >= `layer_threshold_mb` (default `4 MB`: e.g. `numpy`, `numpy.libs`, `cv2`, `PyQt6`, `PySide6`, `matplotlib`, `cryptography`, `PIL`, etc.).
- `deps` — remaining `site-packages` dependencies.
- `app` — your application code and assets.

Benefits:
1. **Shared disk cache:** multiple PyBolt apps reuse ONE copy of `runtime`, `numpy`, `cv2`, `PIL`, etc. in `%LOCALAPPDATA%\pybolt\layers\<id>\` via parallel NTFS hardlinks.
2. **Parallel cold extraction:** missing layers extract concurrently across CPU cores via `std::thread::scope`.
3. **Instant warm launches:** CPython runs in-process via `python3X.dll` (`Py_Main`) without spawning a child `python.exe`.
4. **Automatic & global cache hygiene:** old cache folders of the same app are pruned automatically on new version extraction; incremental build layers and `--pyc` `stdlib.zip` live in the global OS cache (`%LOCALAPPDATA%\pybolt\build-cache\`) keeping project directories clean.

## Synthetic Benchmark (`PyBolt` vs `PyInstaller`)

Measured on Windows 10 (Python 3.13.5) using the public synthetic demo [`examples/bench_demo.py`](examples/bench_demo.py) (`PyQt6` + `numpy` + `Pillow`, windowed GUI, config [`examples/bench_demo.toml`](examples/bench_demo.toml)):

| Metric | PyBolt (`PYBOLT02`) | PyInstaller 6.22.3 (`--onefile`) |
| :--- | ---: | ---: |
| **Clean build time** | **5.66 s** | 22.31 s (**3.9× slower**) |
| **Warm GUI launch (to visible window)** | **192–193 ms** | Re-unpacks to `%TEMP%` on every launch |
| **Cold GUI launch (1st run, full extract)** | **2.22 s** | Every launch |
| **Final EXE size** | **39.37 MB** (`zstd -6`, zero manual excludes) | 54.55 MB |

*(Note: on a real heavy PyQt6/OpenCV/NumPy/Paramiko app with tuned `binary_excludes`/`path_excludes` in `pybolt.toml`, PyBolt produced a smaller EXE than PyInstaller with ~5.3× faster builds and ~3.3× faster warm GUI launches.)*

### Reproduce the benchmark

```powershell
# Build & benchmark with PyBolt
pybolt build --config examples\bench_demo.toml
pybolt bench dist\bench\BenchDemo_pybolt.exe --cold --runs 2

# Compare with PyInstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name BenchDemo_pyi --distpath dist\bench --workpath dist\bench\pyi_work `
  examples\bench_demo.py
```

## Installation

### Quick Install (one-liner)

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/pirat786/pybolt/master/install.ps1 | iex
```

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/pirat786/pybolt/master/install.sh | bash
```

**Via Cargo (from Git):**
```powershell
cargo install --git https://github.com/pirat786/pybolt pybolt-stub --force
cargo install --git https://github.com/pirat786/pybolt pybolt --force
```

### From Local Source Clone

**Windows:**
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```
Installs `pybolt.exe` and `pybolt-stub.exe` into `%USERPROFILE%\.cargo\bin\` and adds it to `PATH`.

**Linux / macOS:**
```bash
chmod +x ./install.sh
./install.sh
```

Verify installation:
```powershell
pybolt doctor
```

## Quick Start

### Using `pybolt.toml` (recommended, like `.spec`)
```powershell
cd path\to\your\project
pybolt init        # creates starter pybolt.toml
pybolt build       # builds using pybolt.toml
```

Example `pybolt.toml`:
```toml
[app]
name = "MyApp"
entry = "main.py"
output = "dist/MyApp.exe"
windowed = true
icon = "assets/icon.ico"
version = "1.0.0.0"
company = "My Company"
description = "My Desktop Tool"
uac_admin = false
crash_log = true        # writes <app>_error.txt + shows MessageBoxW on windowed crash
persist_cache = true    # set false for ephemeral %TEMP% mode (deleted on exit)

[build]
zstd_level = 6
tree_shake = true
slim = false            # set true to strip site-packages tests/dev files (.h/.c/.md)
site_packages = true
stdlib_zip = true
pyc = true              # precompile stdlib.zip to .pyc (much faster startup)
smoke_test = true       # auto-check built executable launches cleanly
profile = false
layer_threshold_mb = 4  # packages >= this size get their own shared pkg-<name> layer
hidden_imports = []
excludes = ["tests", "pytest", "tkinter", "matplotlib", "pandas"]
binary_excludes = []
path_excludes = []
keep_binaries = []      # override binary_excludes / PE Qt pruning
keep_paths = []         # override path_excludes / PE Qt pruning
add_data = []
```
*(Unknown keys in `pybolt.toml` are rejected at build time to catch typos early.)*

### Using CLI flags directly (or inside `build.bat`)
```powershell
pybolt build main.py -o dist\MyApp.exe `
  --windowed --icon assets\icon.ico --app-version 1.0.0.0 `
  --company "My Company" --description "My Desktop Tool" `
  --site-packages --tree-shake --stdlib-zip --pyc `
  --crash-log --smoke-test --profile --level 6
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `pybolt init [--entry main.py] [--output pybolt.toml] [--force]` | Generate starter `pybolt.toml` |
| `pybolt build [entry.py] [--config pybolt.toml] ...` | Build bundled executable |
| `pybolt inspect <exe>` | Show embedded manifest, runtime info, and `PYBOLT02` layers |
| `pybolt bench <exe> [--cold] [--runs 3] [--timeout-ms 15000]` | Measure real launch time until visible window appears (`--cold` clears both bundle cache and its shared layers) |
| `pybolt cache list` | Show cached bundle folders, shared `layers/` size, and total |
| `pybolt cache prune [--keep 3]` | Remove oldest cached bundles and GC unreferenced shared layers |
| `pybolt cache clear` | Clear `cache/`, shared `layers/`, and `build-cache/` |
| `pybolt cache import <path>` | Import external `.zst` layers into local shared `layers/` pool (for `--thin` offline use) |
| `pybolt trim-merge <locks...> -o pybolt.trim.lock` | Merge multiple `--auto-trim` lockfiles into one cumulative allowlist |
| `pybolt keygen -o pybolt.key` | Generate an Ed25519 keypair for signing `.pybpatch` updates |
| `pybolt diff <old> <new> -o v2.pybpatch --sign-key pybolt.key` | Create a signed delta patch with only changed layers |
| `pybolt patch <exe> <patch.pybpatch> [--rewrite-exe]` | Apply `.pybpatch` in cache (preserves Authenticode) or rewrite EXE |
| `pybolt doctor` | Check binary, stub, detected Python/`venv`, and caches |

## Key Build Flags

- `--windowed` — patch PE subsystem to GUI (no console window)
- `--icon <path.ico>` — embed Windows icon (`RT_ICON` / `RT_GROUP_ICON`)
- `--app-version <x.y.z.w>` / `--company` / `--description` — embed `VS_VERSIONINFO` + `RT_MANIFEST` (`longPathAware`, `PerMonitorV2` DPI)
- `--uac-admin` — request administrator elevation in manifest
- `--tree-shake` — entry-rooted AST tracer (supports `src/` layouts and PEP 420 namespace packages, skips `if TYPE_CHECKING:` and optional `try/except ImportError` in `site-packages`, resolves `.dist-info` via `importlib.metadata.packages_distributions()`), automatic PE Import Table BFS pruning of unused `PyQt6`/`PySide6` DLLs/PYDs/plugins, and filtering of unused CPython `DLLs/` (`_test*`, `tcl`/`tk`, `sqlite3`)
- `--slim` — opt-in stripping of `site-packages` nested `tests`/`test` folders and dev/doc files (`.h`/`.c`/`.cpp`/`.pxd`/`.md`/`.rst`/`.map`)
- `--keep-binary <pattern>` / `--keep-path <pattern>` — force-keep files matching wildcards (overrides excludes and PE Qt pruning)
- `--stdlib-zip` + `--pyc` — pack pure-Python stdlib as precompiled `.pyc` inside `runtime/stdlib.zip` (cached across builds)
- `--deps-zip` — pack pure-Python `site-packages` into `runtime/deps.zip` (cached across builds)
- `--bytecode-only` — compile `app/*.py` to `.pyc` bytecode and omit `.py` sources
- `--onedir` — output a ready-to-run directory instead of a self-extracting single executable
- `--splash <path>` — embed a `.bmp`/`.png` splash screen shown during cold extraction on Windows
- `--sign-cmd <cmd>` — run a signing command (e.g. `signtool ... {exe}`); `read_footer` supports trailing Authenticode signatures
- `--crash-log` — write uncaught exceptions (including startup errors) to `<app>_error.txt` (and show `MessageBoxW` in GUI mode)
- `--no-persist-cache` — extract to `%TEMP%` and delete on exit
- `--subprocess` — force spawning `python.exe`/`pythonw.exe` instead of in-process `python3X.dll`
- `--no-frozen-shim` — disable `sys.frozen = True` / `sys._MEIPASS` shim
- `--profile` — show top 10 folders/packages, top 8 extensions, top 15 largest files, duplicate check, and optimization `[hint]`s
- `--smoke-test` / `--smoke-arg <arg>` — verify built executable starts cleanly
- **Section-aware BCJ + LDM + BLAKE3 DLL dedup** (enabled by default; `--no-bcj` to disable) — reversible x86-64 `.text` BCJ pre-filter + `zstd` Long-Distance Matching (`windowLog=25`) + hardlink dedup of identical binaries across wheels (zero AV penalty, bit-identical extracted files)
- `--auto-trim` (`--auto-trim-seconds <N>`, `--trim-lock <path>`) — runs a temporary `--onedir` probe with `sys.addaudithook` + OS module enumeration to record actually used packages/DLLs/plugins into `pybolt.trim.lock` and rebuilds minimally
- `--async-boot` — extracts hot layers synchronously, starts Python immediately, and unpacks heavy cold layers (`cv2`, `numpy`, etc.) in background Rust threads
- `--thin` + `--layer-store <dir|file://|https://>` — embeds only `app/` (~1–3 MB EXE) and resolves heavy BLAKE3-pinned layers from shared local/LAN/HTTPS stores
- `--patch-pubkey <hex|.pub>` + `--patch-epoch <N>` — enables Ed25519-verified cache-side `.pybpatch` hot-patching with anti-downgrade protection (`<exe> --pybolt-apply-patch <file.pybpatch>`)

## Architecture & Tests

- `crates/core` — `PYBOLT01`/`PYBOLT02` overlay format with size bounds, buffered `zstd` extraction, parallel `std::thread::scope` layer extraction & NTFS hardlink assembly, zip-slip protection (`safe_join`).
- `crates/stub` — lightweight size-optimized bootloader (`pybolt-stub.exe`), in-process CPython via `libloading` (`Py_Main`), `tcl/` env setup, crash log & `MessageBoxW`, auto-pruning, `.pybolt_layers` tracking.
- `crates/cli` — modular streaming bundler: `bundler.rs` (low-RAM stream hashing + parallel `rayon` layer compression), `collector.rs` (safe-by-default file collection + PE Import Table Qt pruning), `stdlib_zip.rs` (CRC-32 stored-ZIP + cached `--pyc`), `bundle_profile.rs`, `pe_resources.rs` (PE resource patcher & import parser), `treeshake.rs`, `config.rs` (`deny_unknown_fields`).

Build & run unit + E2E tests:
```powershell
cargo build --workspace
cargo test --workspace
```

## License

MIT

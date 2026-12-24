# PyBolt

**[English version (README.md)](README.md)**

Быстрый сборщик Python-приложений в один `.exe` на Rust со **слоёным форматом `PYBOLT02`**, параллельной распаковкой `zstd`, общим кэшем слоёв (NTFS hardlinks), предкомпиляцией `stdlib.zip` (`--pyc`), tree-shaking (AST + анализ таблицы импортов PE), Windows PE-ресурсами (`.ico`, `VS_VERSIONINFO`, `longPathAware`, `PerMonitorV2` DPI, UAC-манифест), совместимостью `sys.frozen` / `sys._MEIPASS`, логом ошибок и запуском CPython **внутри процесса** (`python3X.dll`).

## Как это работает (простыми словами)

Обычный `--onefile` складывает всё в один большой мешок и заново распаковывает его в `%TEMP%` при **каждом** запуске. **PyBolt** делит сборку на независимые «полки» (слои) с собственным `blake3`-хэшем:
- `runtime` — `python3X.dll`, базовые библиотеки, `tcl/` (подхватывается автоматически для `tkinter`) и `stdlib.zip`.
- `pkg-<имя>` — отдельные слои, автоматически выделяемые для любых пакетов крупнее `layer_threshold_mb` (по умолчанию `4 МБ`: `numpy`, `numpy.libs`, `cv2`, `PyQt6`, `PySide6`, `matplotlib`, `cryptography`, `PIL` и др.).
- `deps` — остальные пакеты из `site-packages`.
- `app` — только твой код и ресурсы.

Что это даёт:
1. **Общий кэш на диске:** если у пользователя стоят несколько программ, собранных PyBolt, общие библиотеки (`Python`, `numpy`, `cv2`, `PIL`) хранятся в `%LOCALAPPDATA%\pybolt\layers\<id>\` **в одном экземпляре** (через параллельные NTFS hardlinks).
2. **Параллельная распаковка:** недостающие слои распаковываются одновременно на всех ядрах CPU (`std::thread::scope`).
3. **Быстрый обычный запуск:** CPython запускается прямо внутри процесса через `python3X.dll` (`Py_Main`), без лишнего дочернего `python.exe`.
4. **Авто-очистка и чистый проект:** при распаковке новой версии старые кэш-папки этого же приложения удаляются автоматически; кэш слоёв сборки и `--pyc` `stdlib.zip` хранится глобально в `%LOCALAPPDATA%\pybolt\build-cache\`, не засоряя папку проекта.

## Синтетическое сравнение (`PyBolt` vs `PyInstaller`)

Замер выполнен на Windows 10 (Python 3.13.5) на публичном демо-скрипте [`examples/bench_demo.py`](examples/bench_demo.py) (`PyQt6` + `numpy` + `Pillow`, GUI-окно, конфиг [`examples/bench_demo.toml`](examples/bench_demo.toml)):

| Метрика | PyBolt (`PYBOLT02`) | PyInstaller 6.22.3 (`--onefile`) |
| :--- | ---: | ---: |
| **Сборка с нуля** | **5.66 с** | 22.31 с (**в 3.9× медленнее**) |
| **Тёплый запуск GUI (до видимого окна)** | **192–193 мс** | Перераспаковка в `%TEMP%` каждый раз |
| **1-й запуск GUI (Cold, полная распаковка)** | **2.22 с** | Каждый запуск |
| **Размер `.exe`** | **39.37 МБ** (`zstd -6`, без ручных exclude) | 54.55 МБ |

*(Примечание: на реальных тяжёлых GUI-приложениях с настроенными `binary_excludes` / `path_excludes` в `pybolt.toml` PyBolt даёт меньший размер `.exe`, сборку в ~5× быстрее и тёплый старт окна ~0.6 с.)*

### Как повторить замер

```powershell
# Сборка и бенчмарк через PyBolt
pybolt build --config examples\bench_demo.toml
pybolt bench dist\bench\BenchDemo_pybolt.exe --cold --runs 2

# Сравнение с PyInstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name BenchDemo_pyi --distpath dist\bench --workpath dist\bench\pyi_work `
  examples\bench_demo.py
```

## Установка

### Быстрая установка (одной командой)

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/pirat786/pybolt/master/install.ps1 | iex
```

**Linux / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/pirat786/pybolt/master/install.sh | bash
```

**Через Cargo (из Git):**
```powershell
cargo install --git https://github.com/pirat786/pybolt pybolt-stub --force
cargo install --git https://github.com/pirat786/pybolt pybolt --force
```

### Из локальной копии репозитория

**Windows:**
```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```
Устанавливает `pybolt.exe` и `pybolt-stub.exe` в `%USERPROFILE%\.cargo\bin\` и добавляет папку в `PATH`.

**Linux / macOS:**
```bash
chmod +x ./install.sh
./install.sh
```

Проверка установки:
```powershell
pybolt doctor
```

## Быстрый старт

### Через `pybolt.toml` (рекомендуется, аналог `.spec`)
```powershell
cd C:\путь\к\проекту
pybolt init        # создаст стартовый pybolt.toml
pybolt build       # соберёт по pybolt.toml
```

Пример `pybolt.toml`:
```toml
[app]
name = "MyApp"
entry = "main.py"
output = "dist/MyApp.exe"
windowed = true
icon = "assets/icon.ico"
version = "1.0.0.0"
company = "My Company"
description = "Моё приложение"
uac_admin = false
crash_log = true        # пишет <app>_error.txt и показывает MessageBoxW при ошибке
persist_cache = true    # false = распаковка в %TEMP% с удалением при выходе

[build]
zstd_level = 6
tree_shake = true
slim = false            # true = удалять вложенные tests/test и dev-файлы (.h/.c/.md)
site_packages = true
stdlib_zip = true
pyc = true              # предкомпиляция stdlib.zip в .pyc (быстрый старт)
smoke_test = true       # автопроверка живого запуска после сборки
profile = false
layer_threshold_mb = 4  # порог размера для выделения пакета в отдельный слой pkg-<name>
hidden_imports = []
excludes = ["tests", "pytest", "tkinter", "matplotlib", "pandas"]
binary_excludes = []
path_excludes = []
keep_binaries = []      # принудительно оставлять бинарники (перекрывает exclude и PE-прунинг)
keep_paths = []         # принудительно оставлять пути
add_data = []
```
*(Неизвестные ключи в `pybolt.toml` отклоняются при сборке, чтобы сразу ловить опечатки.)*

### Через команды терминала (или в `build.bat`)
```powershell
pybolt build main.py -o dist\MyApp.exe `
  --windowed --icon assets\icon.ico --app-version 1.0.0.0 `
  --company "My Company" --description "Моё приложение" `
  --site-packages --tree-shake --stdlib-zip --pyc `
  --crash-log --smoke-test --profile --level 6
```

## Основные команды

| Команда | Назначение |
| :--- | :--- |
| `pybolt init [--entry main.py] [--output pybolt.toml] [--force]` | Создать стартовый `pybolt.toml` |
| `pybolt build [entry.py] [--config pybolt.toml] ...` | Собрать исполняемый файл |
| `pybolt inspect <exe>` | Показать манифест, параметры рантайма и слои `PYBOLT02` |
| `pybolt bench <exe> [--cold] [--runs 3] [--timeout-ms 15000]` | Измерить время до появления видимого окна (`--cold` очищает кэш бандла и его слои) |
| `pybolt cache list` | Показать содержимое и размер `cache/` и `layers/` |
| `pybolt cache prune [--keep 3]` | Удалить старые кэш-папки и неиспользуемые общие слои |
| `pybolt cache clear` | Очистить `cache/`, общий `layers/` и `build-cache/` |
| `pybolt cache import <path>` | Импортировать внешние `.zst`-слои в локальный пул `layers/` (для оффлайна `--thin`) |
| `pybolt trim-merge <locks...> -o pybolt.trim.lock` | Объединить несколько `pybolt.trim.lock` после разных прогонов `--auto-trim` |
| `pybolt keygen -o pybolt.key` | Сгенерировать пару ключей Ed25519 для подписи `.pybpatch` |
| `pybolt diff <old> <new> -o v2.pybpatch --sign-key pybolt.key` | Создать подписанный дельта-патч только с изменившимися слоями |
| `pybolt patch <exe> <patch.pybpatch> [--rewrite-exe]` | Применить `.pybpatch` в кэш (сохраняя Authenticode) или пересобрать EXE |
| `pybolt doctor` | Проверить установку, stub, Python/`venv` и кэши |

## Полезные флаги сборки

- `--windowed` — переключить PE subsystem в GUI (без чёрной консоли)
- `--icon <path.ico>` — встроить иконку Windows (`RT_ICON` / `RT_GROUP_ICON`)
- `--app-version`, `--company`, `--description` — встроить `VS_VERSIONINFO` + `RT_MANIFEST` (`longPathAware`, `PerMonitorV2` DPI)
- `--uac-admin` — запросить права администратора в манифесте
- `--tree-shake` — трассировка импортов от `entry` (поддержка `src/` и PEP 420 namespace-пакетов, пропуск `if TYPE_CHECKING:` и опциональных `try/except ImportError` в `site-packages`, маппинг `.dist-info` через `importlib.metadata.packages_distributions()`), автоматическая очистка неиспользуемых DLL/PYD/плагинов `PyQt6`/`PySide6` по таблице импортов PE, а также фильтрация неиспользуемых CPython `DLLs/` (`_test*`, `tcl`/`tk`, `sqlite3`)
- `--slim` — дополнительная очистка вложенных `tests`/`test` и dev-файлов (`.h`/`.c`/`.cpp`/`.pxd`/`.md`/`.rst`/`.map`) в `site-packages`
- `--keep-binary <pattern>` / `--keep-path <pattern>` — принудительно сохранить файлы по маске
- `--stdlib-zip` + `--pyc` — упаковка pure-Python stdlib в предкомпилированный `runtime/stdlib.zip` (с кэшированием между сборками)
- `--deps-zip` — упаковка pure-Python пакетов из `site-packages` в `runtime/deps.zip`
- `--bytecode-only` — компиляция `app/*.py` в `.pyc` без включения исходных `.py` в бандл
- `--onedir` — сборка готовой директории вместо самораспаковывающегося одного `.exe`
- `--splash <path>` — нативный Win32 сплеш-скрин (`.bmp`/`.png`) на время холодной распаковки
- `--sign-cmd <cmd>` — команда подписи итогового `.exe` (например, `signtool ... {exe}`); `read_footer` поддерживает Authenticode-подпись в хвосте PE
- `--crash-log` — запись неперехваченных ошибок (включая ошибки запуска) в `<app>_error.txt` + окно `MessageBoxW` в GUI-режиме
- `--no-persist-cache` — режим без постоянного кэша (распаковка в `%TEMP%`, удаление при выходе)
- `--subprocess` — запускать `python.exe`/`pythonw.exe` вместо `python3X.dll` в процессе
- `--profile` — подробный отчёт по топ-10 папкам, топ-8 расширениям, топ-15 файлам, дублям и подсказкам `[hint]`
- `--smoke-test` / `--smoke-arg <arg>` — автоматическая проверка запуска собранного `.exe`
- **Section-aware BCJ + LDM + BLAKE3-дедупликация DLL** (включено по умолчанию, `--no-bcj` для отключения) — обратимый x86-64 BCJ-фильтр по `.text`-секциям + `zstd` Long-Distance Matching (`windowLog=25`) + hardlink-дедупликация одинаковых бинарников (0 риска для антивирусов, файлы на диске бит-в-бит идентичны)
- `--auto-trim` (`--auto-trim-seconds <N>`, `--trim-lock <path>`) — запускает временную `--onedir`-пробу с `sys.addaudithook` и списком загруженных DLL ОС, сохраняет `pybolt.trim.lock` и автоматически урезает лишние пакеты и бинарники
- `--async-boot` — синхронно распаковывает горячие слои, сразу запускает Python и дораспаковывает тяжёлые холодные слои (`cv2`, `numpy` и др.) в фоне потоками Rust
- `--thin` + `--layer-store <dir|file://|https://>` — «тонкий» EXE (~1–3 МБ только с `app/`), подтягивающий тяжёлые слои по 256-битному BLAKE3 из общего пула
- `--patch-pubkey <hex|.pub>` + `--patch-epoch <N>` — проверка Ed25519-подписи и защита от отката при хот-патчинге кэша (или `<exe> --pybolt-apply-patch <file.pybpatch>`)

## Архитектура и тесты

- `crates/core` — формат `PYBOLT01`/`PYBOLT02` с проверкой границ, буферизованная распаковка `zstd`, параллельная распаковка слоёв и линковка NTFS hardlinks (`std::thread::scope`), защита от zip-slip (`safe_join`).
- `crates/stub` — компактный загрузчик (`pybolt-stub.exe`), `in_process` запуск `python3X.dll` (`Py_Main`), настройка `TCL_LIBRARY`/`TK_LIBRARY`, лог ошибок и `MessageBoxW`, авто-очистка старых версий и учёт `.pybolt_layers`.
- `crates/cli` — модульный потоковый сборщик: `bundler.rs` (потоковое хэширование с низким расходом RAM + параллельное сжатие слоёв через `rayon`), `collector.rs` (безопасный сбор файлов + PE-прунинг Qt), `stdlib_zip.rs` (CRC-32 STORE-ZIP + кэшируемый `--pyc`), `bundle_profile.rs`, `pe_resources.rs` (патчер PE-ресурсов и парсер таблицы импортов PE), `treeshake.rs`, `config.rs` (`deny_unknown_fields`).

Сборка и запуск unit + E2E тестов:
```powershell
cargo build --workspace
cargo test --workspace
```

## Лицензия

MIT

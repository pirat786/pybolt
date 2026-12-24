use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PyBoltConfig {
    #[serde(default)]
    pub app: AppConfig,
    #[serde(default)]
    pub build: BuildConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub name: Option<String>,
    pub entry: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub windowed: Option<bool>,
    pub icon: Option<PathBuf>,
    pub uac_admin: Option<bool>,
    pub version: Option<String>,
    pub company: Option<String>,
    pub description: Option<String>,
    pub subprocess: Option<bool>,
    pub crash_log: Option<bool>,
    pub persist_cache: Option<bool>,
    pub frozen_shim: Option<bool>,
    pub splash: Option<PathBuf>,
    pub sign_command: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    pub zstd_level: Option<i32>,
    pub tree_shake: Option<bool>,
    pub slim: Option<bool>,
    pub site_packages: Option<bool>,
    pub single_file: Option<bool>,
    pub stdlib_zip: Option<bool>,
    pub deps_zip: Option<bool>,
    pub bytecode_only: Option<bool>,
    pub onedir: Option<bool>,
    pub pyc: Option<bool>,
    pub smoke_test: Option<bool>,
    pub profile: Option<bool>,
    pub layer_threshold_mb: Option<u64>,
    pub bcj: Option<bool>,
    pub async_boot: Option<bool>,
    pub thin: Option<bool>,
    #[serde(default)]
    pub layer_stores: Vec<String>,
    pub patch_pubkey: Option<String>,
    pub patch_epoch: Option<u64>,
    pub trim_lock: Option<PathBuf>,
    #[serde(default)]
    pub hidden_imports: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub binary_excludes: Vec<String>,
    #[serde(default)]
    pub path_excludes: Vec<String>,
    #[serde(default)]
    pub keep_binaries: Vec<String>,
    #[serde(default)]
    pub keep_paths: Vec<String>,
    #[serde(default)]
    pub add_data: Vec<String>,
}

pub fn load_config(explicit_path: Option<&Path>, entry_hint: Option<&Path>) -> Result<(Option<PathBuf>, PyBoltConfig)> {
    let candidate = if let Some(path) = explicit_path {
        Some(path.to_path_buf())
    } else if let Some(entry) = entry_hint {
        entry
            .parent()
            .map(|p| p.join("pybolt.toml"))
            .filter(|p| p.is_file())
            .or_else(|| {
                let cwd = PathBuf::from("pybolt.toml");
                if cwd.is_file() { Some(cwd) } else { None }
            })
    } else {
        let cwd = PathBuf::from("pybolt.toml");
        if cwd.is_file() { Some(cwd) } else { None }
    };

    let Some(path) = candidate else {
        return Ok((None, PyBoltConfig::default()));
    };

    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read config {}", path.display()))?;
    let cfg: PyBoltConfig = toml::from_str(&raw)
        .with_context(|| format!("Failed to parse TOML config {}", path.display()))?;
    Ok((Some(path), cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_unknown_fields() {
        let bad = r#"
[app]
name = "Test"
unknown_key = true
"#;
        assert!(toml::from_str::<PyBoltConfig>(bad).is_err());

        let bad_build = r#"
[build]
tree_shke = true
"#;
        assert!(toml::from_str::<PyBoltConfig>(bad_build).is_err());
    }

    #[test]
    fn config_parses_valid_fields() {
        let good = r#"
[app]
name = "Test"
frozen_shim = false

[build]
slim = false
layer_threshold_mb = 8
keep_binaries = ["qt6pdf.dll"]
keep_paths = ["*/cv2/data"]
"#;
        let parsed: PyBoltConfig = toml::from_str(good).unwrap();
        assert_eq!(parsed.app.frozen_shim, Some(false));
        assert_eq!(parsed.build.slim, Some(false));
        assert_eq!(parsed.build.layer_threshold_mb, Some(8));
        assert_eq!(parsed.build.keep_binaries, vec!["qt6pdf.dll"]);
        assert_eq!(parsed.build.keep_paths, vec!["*/cv2/data"]);

        let extra = r#"
[app]
splash = "assets/splash.png"
sign_command = "signtool sign /fd SHA256 {exe}"

[build]
deps_zip = true
bytecode_only = true
onedir = true
"#;
        let parsed_extra: PyBoltConfig = toml::from_str(extra).unwrap();
        assert_eq!(parsed_extra.app.splash, Some(PathBuf::from("assets/splash.png")));
        assert_eq!(
            parsed_extra.app.sign_command.as_deref(),
            Some("signtool sign /fd SHA256 {exe}")
        );
        assert_eq!(parsed_extra.build.deps_zip, Some(true));
        assert_eq!(parsed_extra.build.bytecode_only, Some(true));
        assert_eq!(parsed_extra.build.onedir, Some(true));

        let empty: PyBoltConfig = toml::from_str("").unwrap();
        assert_eq!(empty.build.slim, None);
    }
}

use std::collections::HashMap;
use std::path::Path;

pub struct ProfileEntry<'a> {
    pub archive_path: &'a str,
    pub size: u64,
    pub hash: blake3::Hash,
}

pub fn extract_site_packages_rel(archive_path: &str) -> Option<&str> {
    if let Some(rest) = archive_path.strip_prefix("runtime/Lib/site-packages/") {
        return Some(rest);
    }
    if let Some(rest) = archive_path.strip_prefix("runtime/lib/") {
        if let Some((_, after_py)) = rest.split_once('/') {
            if let Some(sp_rest) = after_py.strip_prefix("site-packages/") {
                return Some(sp_rest);
            }
        }
    }
    None
}

pub fn print_bundle_profile(entries: &[ProfileEntry<'_>], stdlib_zip: bool, pyc: bool, slim: bool) {
    let mut ext_stats: HashMap<String, (usize, u64)> = HashMap::new();
    let mut group_stats: HashMap<String, (usize, u64)> = HashMap::new();
    let mut hash_groups: HashMap<blake3::Hash, Vec<(&str, u64)>> = HashMap::new();
    let mut extra_exe_bytes = 0u64;
    let mut extra_exe_count = 0usize;
    let mut font_bytes = 0u64;
    let mut qt_dll_count = 0usize;

    for f in entries {
        let sz = f.size;
        let p = f.archive_path;
        let lower = p.to_ascii_lowercase();

        let ext = Path::new(p)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_else(|| "<noext>".to_string());
        let es = ext_stats.entry(ext.clone()).or_insert((0, 0));
        es.0 += 1;
        es.1 += sz;

        let group = if let Some(rest) = extract_site_packages_rel(p) {
            let top = rest.split('/').next().unwrap_or(rest);
            format!("site-packages/{top}")
        } else if let Some(rest) = p.strip_prefix("app/") {
            if let Some((top, _)) = rest.split_once('/') {
                format!("app/{top}")
            } else {
                "app/(root)".to_string()
            }
        } else if p.starts_with("runtime/DLLs/") {
            "runtime/DLLs".to_string()
        } else if p.starts_with("runtime/tcl/") {
            "runtime/tcl".to_string()
        } else {
            "runtime/(core)".to_string()
        };
        let gs = group_stats.entry(group).or_insert((0, 0));
        gs.0 += 1;
        gs.1 += sz;

        if ext == ".exe" && lower.contains("/site-packages/") {
            extra_exe_bytes += sz;
            extra_exe_count += 1;
        }
        if ext == ".ttf" || ext == ".otf" {
            font_bytes += sz;
        }
        if f.size >= 100 * 1024 {
            hash_groups.entry(f.hash).or_default().push((p, f.size));
        }
        if !slim && lower.contains("/qt6") && ext == ".dll" {
            qt_dll_count += 1;
        }
    }

    let mb = |b: u64| b as f64 / (1024.0 * 1024.0);

    let mut groups: Vec<(String, usize, u64)> = group_stats
        .into_iter()
        .map(|(k, (c, b))| (k, c, b))
        .collect();
    groups.sort_by_key(|a| std::cmp::Reverse(a.2));

    println!("--- Bundle Profile: Top 10 Folders / Packages ---");
    for (g, c, b) in groups.iter().take(10) {
        println!("  {:>7.2} MB  ({:>4} files)  {}", mb(*b), c, g);
    }

    let mut exts: Vec<(String, usize, u64)> = ext_stats
        .into_iter()
        .map(|(k, (c, b))| (k, c, b))
        .collect();
    exts.sort_by_key(|a| std::cmp::Reverse(a.2));

    println!("--- Bundle Profile: Top 8 Extensions ---");
    for (e, c, b) in exts.iter().take(8) {
        println!("  {:>7.2} MB  ({:>4} files)  {}", mb(*b), c, e);
    }

    let mut by_size: Vec<(&str, u64)> = entries.iter().map(|f| (f.archive_path, f.size)).collect();
    by_size.sort_by_key(|a| std::cmp::Reverse(a.1));

    println!("--- Bundle Profile: Top 15 Largest Files ---");
    for (path, size) in by_size.iter().take(15) {
        println!("  {:>7.2} MB  {}", mb(*size), path);
    }

    let mut hints: Vec<String> = Vec::new();
    if stdlib_zip && !pyc {
        hints.push(
            "Enable `pyc = true` (or `--pyc`) to precompile stdlib.zip and cut startup time by ~40-55%."
                .to_string(),
        );
    }
    if extra_exe_count > 0 {
        hints.push(format!(
            "Found {extra_exe_count} extra .exe file(s) in site-packages ({:.2} MB). Add unused ones to `binary_excludes` or `path_excludes`.",
            mb(extra_exe_bytes)
        ));
    }
    if font_bytes >= 2 * 1024 * 1024 {
        hints.push(format!(
            "Found {:.2} MB of fonts (.ttf/.otf). Check if all font families are needed at runtime.",
            mb(font_bytes)
        ));
    }
    for (g, _, b) in &groups {
        if g.starts_with("app/") && g != "app/(root)" && *b >= 5 * 1024 * 1024 {
            hints.push(format!(
                "Large folder in app bundle: `{g}` ({:.2} MB). Exclude non-runtime assets/sources via `excludes`.",
                mb(*b)
            ));
        }
    }
    let mut dup_waste = 0u64;
    let mut dup_examples: Vec<String> = Vec::new();
    for (_, list) in hash_groups {
        if list.len() > 1 {
            let sz = list[0].1;
            dup_waste += sz * (list.len() as u64 - 1);
            if dup_examples.len() < 3 {
                dup_examples.push(format!(
                    "{:.2} MB: {} == {}",
                    mb(sz),
                    list[0].0,
                    list[1].0
                ));
            }
        }
    }
    if dup_waste > 0 {
        hints.push(format!(
            "Duplicate files (>=100 KB) waste {:.2} MB (e.g. {}).",
            mb(dup_waste),
            dup_examples.join("; ")
        ));
    }

    if !slim && qt_dll_count > 8 {
        hints.push(format!(
            "Detected {qt_dll_count} Qt6 DLLs. Pass `--slim` (or `slim = true`) to prune unused Qt modules via PE imports and strip dev/test files.",
        ));
    }
    if !hints.is_empty() {
        println!("--- Optimization Hints ---");
        for h in hints {
            println!("  [hint] {h}");
        }
    }
    println!("-------------------------------------------------");
}

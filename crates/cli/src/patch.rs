use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use walkdir::WalkDir;

use pybolt_core::patch::{
    apply_cache_patch, hex_decode, hex_encode, read_and_verify_patch, read_layer_bytes, write_patch,
};
use pybolt_core::{
    blake3_file_hex, extract_archive_with_options, layers_root_dir, read_footer, validate_safe_id,
    write_footer, LayerDesc, READY_MARKER,
};

/// Resolves `--patch-pubkey` either as a path to a `.pub` file or a 64-hex public key string.
pub fn resolve_pubkey_hex(input: &str) -> Result<String> {
    let p = Path::new(input);
    let raw = if p.is_file() {
        fs::read_to_string(p).with_context(|| format!("Failed to read pubkey {}", p.display()))?
    } else {
        input.to_string()
    };
    let trimmed = raw.trim().to_string();
    let bytes = hex_decode(&trimmed).context("Invalid Ed25519 public key hex")?;
    if bytes.len() != 32 {
        bail!("Ed25519 public key must be 32 bytes (64 hex chars)");
    }
    Ok(trimmed)
}

/// Generates an Ed25519 signing keypair: `<out>` (64-hex private seed) and `<out>.pub` (64-hex public key).
pub fn run_keygen(out_path: &Path) -> Result<()> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| anyhow::anyhow!("Failed to generate OS random bytes: {e}"))?;
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex_encode(&sk.verifying_key().to_bytes());
    let sk_hex = hex_encode(&seed);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, format!("{sk_hex}\n"))?;
    let pub_path = Path::new(&format!("{}.pub", out_path.display())).to_path_buf();
    fs::write(&pub_path, format!("{pk_hex}\n"))?;

    println!("Private key: {}", out_path.display());
    println!("Public key:  {} ({pk_hex})", pub_path.display());
    Ok(())
}

/// Computes a signed `.pybpatch` containing only layers that changed between `old_exe` and `new_exe`.
pub fn run_diff(old_exe: &Path, new_exe: &Path, out_patch: &Path, sign_key_path: &Path) -> Result<()> {
    let mut old_f =
        File::open(old_exe).with_context(|| format!("Failed to open {}", old_exe.display()))?;
    let old_footer = read_footer(&mut old_f)?.context("Old executable has no PyBolt overlay")?;
    let mut new_f =
        File::open(new_exe).with_context(|| format!("Failed to open {}", new_exe.display()))?;
    let new_footer = read_footer(&mut new_f)?.context("New executable has no PyBolt overlay")?;

    let old_ids: HashMap<&str, &str> = old_footer
        .manifest
        .layers
        .iter()
        .map(|l| (l.name.as_str(), l.id.as_str()))
        .collect();

    let mut changed_layers: Vec<LayerDesc> = Vec::new();
    let mut patch_payload: Vec<u8> = Vec::new();
    for layer in &new_footer.manifest.layers {
        let same = old_ids.get(layer.name.as_str()) == Some(&layer.id.as_str());
        if same {
            continue;
        }
        if !layer.embedded {
            bail!(
                "Cannot diff thin non-embedded layer '{}' ({}) into standalone .pybpatch",
                layer.name,
                layer.id
            );
        }
        let bytes = read_layer_bytes(new_exe, new_footer.payload_offset, layer)?;
        let mut cloned = layer.clone();
        cloned.offset = patch_payload.len() as u64;
        cloned.len = bytes.len() as u64;
        patch_payload.extend_from_slice(&bytes);
        changed_layers.push(cloned);
    }

    let seed_hex = fs::read_to_string(sign_key_path)
        .with_context(|| format!("Failed to read signing key {}", sign_key_path.display()))?;
    write_patch(
        out_patch,
        &old_footer.manifest.bundle_id,
        &new_footer.manifest,
        &changed_layers,
        &patch_payload,
        seed_hex.trim(),
    )?;

    let size = fs::metadata(out_patch)?.len();
    println!(
        "Patch created: {} ({} bytes, {} changed layer(s): {})",
        out_patch.display(),
        size,
        changed_layers.len(),
        changed_layers
            .iter()
            .map(|l| l.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Applies a `.pybpatch` either cache-side (default, preserves Authenticode) or by rewriting the EXE.
pub fn run_patch(target_exe: &Path, patch_path: &Path, rewrite_exe: bool) -> Result<()> {
    if !rewrite_exe {
        let new_id = apply_cache_patch(target_exe, patch_path)?;
        println!(
            "Hot-patched {} in cache -> active bundle_id {new_id} (EXE Authenticode preserved)",
            target_exe.display()
        );
        return Ok(());
    }

    let mut orig_f = File::open(target_exe)?;
    let orig_footer =
        read_footer(&mut orig_f)?.context("Target executable has no PyBolt overlay")?;
    let orig = orig_footer.manifest;
    let (header, patch_payload_off) = read_and_verify_patch(
        patch_path,
        orig.patch_pubkey.as_deref(),
        orig.patch_epoch,
    )?;
    if header.from_bundle_id != orig.bundle_id {
        bail!(
            "Patch expects bundle_id {}, but executable is {}",
            header.from_bundle_id,
            orig.bundle_id
        );
    }

    // Reconstruct standalone EXE from stub prefix + unchanged layers + changed layers + new footer.
    let tmp = target_exe.with_extension("patched.tmp");
    {
        let mut out = BufWriter::new(File::create(&tmp)?);
        let mut stub_reader = File::open(target_exe)?;
        let mut remaining = orig_footer.payload_offset;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(buf.len() as u64) as usize;
            let n = stub_reader.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            remaining -= n as u64;
        }

        let mut new_manifest = header.manifest.clone();
        let mut new_offset = 0u64;
        let mut pf = File::open(patch_path)?;
        for layer in &mut new_manifest.layers {
            if !layer.embedded {
                continue;
            }
            if let Some(cl) = header.changed_layers.iter().find(|c| c.id == layer.id) {
                pf.seek(SeekFrom::Start(patch_payload_off + cl.offset))?;
                let mut lbuf = vec![0u8; cl.len as usize];
                pf.read_exact(&mut lbuf)?;
                out.write_all(&lbuf)?;
                layer.offset = new_offset;
                layer.len = lbuf.len() as u64;
                new_offset += layer.len;
            } else if let Some(ol) = orig.layers.iter().find(|o| o.id == layer.id) {
                let lbuf = read_layer_bytes(target_exe, orig_footer.payload_offset, ol)?;
                out.write_all(&lbuf)?;
                layer.offset = new_offset;
                layer.len = lbuf.len() as u64;
                new_offset += layer.len;
            } else {
                bail!("Layer {} missing from patch and original EXE", layer.id);
            }
        }
        new_manifest.compressed_size = new_offset;
        let mut raw_out = out.into_inner()?;
        write_footer(&mut raw_out, new_offset, &new_manifest)?;
        raw_out.flush()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(target_exe) {
            let _ = fs::set_permissions(&tmp, meta.permissions());
        } else {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        }
    }
    let _ = fs::remove_file(target_exe);
    fs::rename(&tmp, target_exe)?;
    println!(
        "Rewrote {} -> bundle_id {}",
        target_exe.display(),
        header.to_bundle_id
    );
    Ok(())
}

/// Imports `<layer_id>.zst` files from a file or directory into `layers_root_dir()`.
pub fn import_layers_from_source(source: &Path) -> Result<usize> {
    let layers_root = layers_root_dir();
    fs::create_dir_all(&layers_root)?;

    let mut zst_files = Vec::new();
    if source.is_file() {
        zst_files.push(source.to_path_buf());
    } else if source.is_dir() {
        for entry in WalkDir::new(source).max_depth(3).into_iter().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("zst") {
                zst_files.push(p.to_path_buf());
            }
        }
    } else {
        bail!("Import source does not exist: {}", source.display());
    }

    let mut imported = 0usize;
    for zst_path in zst_files {
        let Some(stem) = zst_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_safe_id(stem).is_err() {
            continue;
        }
        let target_dir = layers_root.join(stem);
        let ready = fs::read_to_string(target_dir.join(READY_MARKER))
            .map(|c| c.trim() == stem)
            .unwrap_or(false);
        if ready {
            continue;
        }
        let staging = layers_root.join(format!("{stem}.tmp.{}", std::process::id()));
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        fs::create_dir_all(&staging)?;
        let zst_len = fs::metadata(&zst_path)?.len();
        let mut f = File::open(&zst_path)?;
        // Try BCJ=true if PE/ELF headers are present (apply_bcj_sections is a no-op on non-binaries)
        let _b3 = blake3_file_hex(&zst_path)?;
        if let Err(err) = extract_archive_with_options(&mut f, 0, zst_len, &staging, true) {
            let _ = fs::remove_dir_all(&staging);
            return Err(err.into());
        }
        fs::write(staging.join(READY_MARKER), stem)?;
        let _ = fs::remove_dir_all(&target_dir);
        fs::rename(&staging, &target_dir)?;
        imported += 1;
    }

    Ok(imported)
}

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    apply_dedup_links, cache_root_dir, extract_and_link_layers_with_sources,
    extract_archive_with_options, layers_root_dir, link_or_copy_dir, read_footer, validate_safe_id,
    BundleManifest, LayerDesc, LAST_USED_MARKER, LAYERS_MARKER, READY_MARKER,
};

pub const MAGIC_PATCH: &[u8; 8] = b"PYBPATCH";
pub const OVERRIDE_MANIFEST_NAME: &str = ".pybolt_manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchHeader {
    pub from_bundle_id: String,
    pub to_bundle_id: String,
    pub patch_epoch: u64,
    pub manifest: BundleManifest,
    pub changed_layers: Vec<LayerDesc>,
    pub signature_hex: String,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode(hex: &str) -> io::Result<Vec<u8>> {
    let s = hex.trim();
    if (s.len() & 1) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hex string has odd length",
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex character"))?;
        out.push(byte);
    }
    Ok(out)
}

fn canonical_signing_message(
    from_bundle_id: &str,
    to_bundle_id: &str,
    patch_epoch: u64,
    manifest_json: &[u8],
    payload_blake3: &[u8; 32],
) -> Vec<u8> {
    let manifest_hash = blake3::hash(manifest_json);
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"PYBOLT-PATCH-V1\0");
    msg.extend_from_slice(from_bundle_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(to_bundle_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&patch_epoch.to_le_bytes());
    msg.extend_from_slice(manifest_hash.as_bytes());
    msg.extend_from_slice(payload_blake3);
    msg
}

pub fn write_patch(
    out_path: &Path,
    from_bundle_id: &str,
    manifest: &BundleManifest,
    changed_layers: &[LayerDesc],
    payload: &[u8],
    signing_seed_hex: &str,
) -> io::Result<()> {
    let seed_bytes = hex_decode(signing_seed_hex)?;
    let seed_arr: [u8; 32] = seed_bytes.try_into().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "Ed25519 seed must be 32 bytes")
    })?;
    let signing_key = SigningKey::from_bytes(&seed_arr);

    let manifest_json = serde_json::to_vec(manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload_hash = *blake3::hash(payload).as_bytes();
    let msg = canonical_signing_message(
        from_bundle_id,
        &manifest.bundle_id,
        manifest.patch_epoch,
        &manifest_json,
        &payload_hash,
    );
    let sig = signing_key.sign(&msg);

    let header = PatchHeader {
        from_bundle_id: from_bundle_id.to_string(),
        to_bundle_id: manifest.bundle_id.clone(),
        patch_epoch: manifest.patch_epoch,
        manifest: manifest.clone(),
        changed_layers: changed_layers.to_vec(),
        signature_hex: hex_encode(&sig.to_bytes()),
    };
    let header_bytes = serde_json::to_vec(&header)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "patch header too large"))?;

    let mut f = File::create(out_path)?;
    f.write_all(MAGIC_PATCH)?;
    f.write_all(&header_len.to_le_bytes())?;
    f.write_all(&header_bytes)?;
    f.write_all(payload)?;
    f.flush()?;
    Ok(())
}

pub fn read_and_verify_patch(
    patch_path: &Path,
    expected_pubkey_hex: Option<&str>,
    min_epoch: u64,
) -> io::Result<(PatchHeader, u64)> {
    let mut f = File::open(patch_path)?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)?;
    if &magic != MAGIC_PATCH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid .pybpatch magic header",
        ));
    }
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)?;
    let header_len = u32::from_le_bytes(len_buf) as usize;
    if header_len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Patch header exceeds 16 MB limit",
        ));
    }
    let mut header_bytes = vec![0u8; header_len];
    f.read_exact(&mut header_bytes)?;
    let header: PatchHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    validate_safe_id(&header.from_bundle_id)?;
    validate_safe_id(&header.to_bundle_id)?;

    if header.patch_epoch < min_epoch {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Anti-downgrade rejected patch epoch {} < {}",
                header.patch_epoch, min_epoch
            ),
        ));
    }

    let payload_offset = 12u64 + header_len as u64;
    let mut payload_hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        payload_hasher.update(&buf[..n]);
    }
    let payload_hash = *payload_hasher.finalize().as_bytes();

    if let Some(pk_hex) = expected_pubkey_hex {
        let pk_bytes = hex_decode(pk_hex)?;
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Ed25519 pubkey must be 32 bytes")
        })?;
        let verifying_key = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let sig_bytes = hex_decode(&header.signature_hex)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Ed25519 signature must be 64 bytes")
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        let manifest_json = serde_json::to_vec(&header.manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let msg = canonical_signing_message(
            &header.from_bundle_id,
            &header.to_bundle_id,
            header.patch_epoch,
            &manifest_json,
            &payload_hash,
        );
        verifying_key.verify(&msg, &sig).map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Ed25519 patch signature verification failed",
            )
        })?;
    }

    Ok((header, payload_offset))
}

/// Applies a verified `.pybpatch` into the local cache without mutating `exe_path`
/// (preserving Windows Authenticode signatures). Writes `<orig_bundle_id>.override`.
pub fn apply_cache_patch(exe_path: &Path, patch_path: &Path) -> io::Result<String> {
    let mut exe_file = File::open(exe_path)?;
    let footer = read_footer(&mut exe_file)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Target executable has no PyBolt overlay",
        )
    })?;
    let orig = footer.manifest;
    let (header, patch_payload_offset) = read_and_verify_patch(
        patch_path,
        orig.patch_pubkey.as_deref(),
        orig.patch_epoch,
    )?;

    if header.from_bundle_id != orig.bundle_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Patch expects bundle_id {}, but executable is {}",
                header.from_bundle_id, orig.bundle_id
            ),
        ));
    }

    let layers_root = layers_root_dir();
    fs::create_dir_all(&layers_root)?;

    // Extract changed layers from the .pybpatch payload into layers_root/<id>.
    for cl in &header.changed_layers {
        validate_safe_id(&cl.id)?;
        let target_dir = layers_root.join(&cl.id);
        let ready = fs::read_to_string(target_dir.join(READY_MARKER))
            .map(|c| c.trim() == cl.id)
            .unwrap_or(false);
        if !ready {
            let staging = layers_root.join(format!("{}.tmp.{}", cl.id, std::process::id()));
            if staging.exists() {
                let _ = fs::remove_dir_all(&staging);
            }
            fs::create_dir_all(&staging)?;
            let mut pf = File::open(patch_path)?;
            let off = patch_payload_offset
                .checked_add(cl.offset)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "patch offset overflow"))?;
            if let Err(err) =
                extract_archive_with_options(&mut pf, off, cl.len, &staging, cl.bcj_filtered)
            {
                let _ = fs::remove_dir_all(&staging);
                return Err(err);
            }
            fs::write(staging.join(READY_MARKER), &cl.id)?;
            let _ = fs::remove_dir_all(&target_dir);
            fs::rename(&staging, &target_dir)?;
        }
    }

    // Assemble the patched bundle directory via hardlinks (unchanged layers from EXE or cache).
    let root = cache_root_dir();
    fs::create_dir_all(&root)?;
    let new_cache_dir = root.join(&header.to_bundle_id);
    let staging_dir = root.join(format!("{}.tmp.{}", header.to_bundle_id, std::process::id()));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    fs::create_dir_all(&staging_dir)?;

    let mut unchanged_from_exe: Vec<LayerDesc> = Vec::new();
    for layer in &header.manifest.layers {
        validate_safe_id(&layer.id)?;
        let ldir = layers_root.join(&layer.id);
        let ready = fs::read_to_string(ldir.join(READY_MARKER))
            .map(|c| c.trim() == layer.id)
            .unwrap_or(false);
        if ready {
            let _ = fs::write(
                ldir.join(LAST_USED_MARKER),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs().to_string())
                    .unwrap_or_else(|_| "0".to_string()),
            );
            link_or_copy_dir(&ldir, &staging_dir)?;
        } else if let Some(orig_layer) = orig.layers.iter().find(|ol| ol.id == layer.id) {
            unchanged_from_exe.push(orig_layer.clone());
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Layer {} not found in patch or base EXE", layer.id),
            ));
        }
    }

    if !unchanged_from_exe.is_empty() {
        extract_and_link_layers_with_sources(
            exe_path,
            footer.payload_offset,
            &unchanged_from_exe,
            &layers_root,
            &staging_dir,
            &header.manifest.layer_sources,
        )?;
    }

    if !header.manifest.dedup_links.is_empty() {
        apply_dedup_links(&staging_dir, &header.manifest.dedup_links)?;
    }

    let manifest_json = serde_json::to_vec(&header.manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(staging_dir.join(OVERRIDE_MANIFEST_NAME), &manifest_json)?;
    let layer_ids: Vec<&str> = header
        .manifest
        .layers
        .iter()
        .map(|l| l.id.as_str())
        .collect();
    let _ = fs::write(staging_dir.join(LAYERS_MARKER), layer_ids.join("\n"));
    fs::write(staging_dir.join(READY_MARKER), &header.to_bundle_id)?;

    if new_cache_dir.exists() {
        let _ = fs::remove_dir_all(&new_cache_dir);
    }
    fs::rename(&staging_dir, &new_cache_dir)?;

    let override_file = root.join(format!("{}.override", orig.bundle_id));
    fs::write(override_file, &header.to_bundle_id)?;
    Ok(header.to_bundle_id)
}

/// Resolves an active cache-side hot-patch override for `orig_bundle_id` if valid.
pub fn resolve_override_bundle(orig: &BundleManifest) -> Option<(PathBuf, BundleManifest)> {
    let root = cache_root_dir();
    let override_file = root.join(format!("{}.override", orig.bundle_id));
    let target_id = fs::read_to_string(&override_file).ok()?;
    let target_id = target_id.trim();
    if validate_safe_id(target_id).is_err() {
        return None;
    }
    let dir = root.join(target_id);
    let ready = fs::read_to_string(dir.join(READY_MARKER))
        .map(|c| c.trim() == target_id)
        .unwrap_or(false);
    if !ready {
        return None;
    }
    let manifest_bytes = fs::read(dir.join(OVERRIDE_MANIFEST_NAME)).ok()?;
    let patched_manifest: BundleManifest = serde_json::from_slice(&manifest_bytes).ok()?;
    if patched_manifest.patch_epoch < orig.patch_epoch {
        return None;
    }
    Some((dir, patched_manifest))
}

/// Helper for `write_patch` / `read_footer`: reads raw bytes of a layer from an EXE file.
pub fn read_layer_bytes(exe_path: &Path, payload_offset: u64, layer: &LayerDesc) -> io::Result<Vec<u8>> {
    let mut f = File::open(exe_path)?;
    let off = payload_offset
        .checked_add(layer.offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "layer offset overflow"))?;
    f.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; layer.len as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_manifest(id: &str, epoch: u64) -> BundleManifest {
        BundleManifest {
            format_version: 3,
            app_name: "PatchTest".into(),
            bundle_id: id.into(),
            entry_script: "main.py".into(),
            python_exe: "python.exe".into(),
            python_gui_exe: None,
            python_dll: None,
            runtime_dir: "runtime".into(),
            app_dir: "app".into(),
            windowed: false,
            use_subprocess: false,
            version: None,
            uac_admin: false,
            stdlib_zip: false,
            deps_zip: false,
            onedir: false,
            frozen_shim: true,
            crash_log: false,
            persist_cache: true,
            layers: Vec::new(),
            dedup_links: Vec::new(),
            async_cold_layers: false,
            layer_sources: Vec::new(),
            patch_pubkey: None,
            patch_epoch: epoch,
            file_count: 1,
            raw_size: 10,
            compressed_size: 5,
            zstd_level: 3,
        }
    }

    #[test]
    fn ed25519_patch_sign_verify_and_anti_downgrade() {
        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk_hex = hex_encode(&sk.verifying_key().to_bytes());
        let seed_hex = hex_encode(&seed);

        let tmp = std::env::temp_dir().join("pybolt_patch_unit.pybpatch");
        let manifest = dummy_manifest("bundle_v2_0001", 2);
        write_patch(&tmp, "bundle_v1_0001", &manifest, &[], b"PAYLOAD", &seed_hex).unwrap();

        let (hdr, _) = read_and_verify_patch(&tmp, Some(&pk_hex), 1).unwrap();
        assert_eq!(hdr.to_bundle_id, "bundle_v2_0001");
        assert_eq!(hdr.patch_epoch, 2);

        // Anti-downgrade must reject epoch 2 when min_epoch is 3
        let err = read_and_verify_patch(&tmp, Some(&pk_hex), 3).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Tampering payload must fail Ed25519 verification
        let mut bytes = fs::read(&tmp).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&tmp, &bytes).unwrap();
        let err2 = read_and_verify_patch(&tmp, Some(&pk_hex), 1).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_file(&tmp);
    }
}

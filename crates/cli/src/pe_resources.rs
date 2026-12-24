#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::fs;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{bail, Result};
#[cfg(windows)]
use anyhow::Context;

#[cfg_attr(not(windows), allow(dead_code))]
pub struct PePatchOptions<'a> {
    pub icon_path: Option<&'a Path>,
    pub splash_bmp: Option<&'a [u8]>,
    pub uac_admin: bool,
    pub app_name: &'a str,
    pub version: Option<&'a str>,
    pub company: Option<&'a str>,
    pub description: Option<&'a str>,
}

/// Patches the PE OptionalHeader Subsystem field to switch between GUI (2) and CUI (3).
pub fn patch_pe_subsystem(exe_bytes: &mut [u8], windowed: bool) -> Result<()> {
    if exe_bytes.len() < 0x40 || &exe_bytes[0..2] != b"MZ" {
        return Ok(());
    }
    let pe_offset = u32::from_le_bytes(exe_bytes[0x3C..0x40].try_into().unwrap()) as usize;
    if pe_offset + 94 > exe_bytes.len() || &exe_bytes[pe_offset..pe_offset + 4] != b"PE\0\0" {
        bail!("Invalid PE header while patching subsystem");
    }
    // PE sig (4) + IMAGE_FILE_HEADER (20) + OptionalHeader.Subsystem offset (68) = 92
    let subsystem_offset = pe_offset + 92;
    let subsystem: u16 = if windowed { 2 } else { 3 };
    exe_bytes[subsystem_offset..subsystem_offset + 2].copy_from_slice(&subsystem.to_le_bytes());
    Ok(())
}

#[cfg(windows)]
mod win_pe {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const RT_ICON: usize = 3;
    const RT_GROUP_ICON: usize = 14;
    const RT_VERSION: usize = 16;
    const RT_MANIFEST: usize = 24;
    const LANG_NEUTRAL: u16 = 0;

    fn pad4(buf: &mut Vec<u8>) {
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn push_wstr_null(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    fn parse_ver_tuple(ver: &str) -> (u16, u16, u16, u16) {
        let mut parts = ver.split('.').filter_map(|p| p.parse::<u16>().ok());
        (
            parts.next().unwrap_or(1),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    }

    fn build_string_entry(key: &str, value: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
        let val_units = value.encode_utf16().count() as u16 + 1;
        b.extend_from_slice(&val_units.to_le_bytes()); // wValueLength (in WCHARs)
        b.extend_from_slice(&1u16.to_le_bytes()); // wType = text
        push_wstr_null(&mut b, key);
        pad4(&mut b);
        push_wstr_null(&mut b, value);
        let len = b.len() as u16;
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn build_version_info(opts: &PePatchOptions<'_>) -> Vec<u8> {
        let ver_str = opts.version.unwrap_or("1.0.0.0");
        let (v0, v1, v2, v3) = parse_ver_tuple(ver_str);
        let ver_ms = ((v0 as u32) << 16) | (v1 as u32);
        let ver_ls = ((v2 as u32) << 16) | (v3 as u32);

        let desc = opts.description.unwrap_or(opts.app_name);
        let company = opts.company.unwrap_or("");
        let orig_file = format!("{}.exe", opts.app_name);

        // StringTable ("040904B0" = US English, Unicode)
        let mut st = Vec::new();
        st.extend_from_slice(&0u16.to_le_bytes()); // wLength
        st.extend_from_slice(&0u16.to_le_bytes()); // wValueLength
        st.extend_from_slice(&1u16.to_le_bytes()); // wType = text
        push_wstr_null(&mut st, "040904B0");
        for (k, v) in [
            ("CompanyName", company),
            ("FileDescription", desc),
            ("FileVersion", ver_str),
            ("InternalName", opts.app_name),
            ("OriginalFilename", orig_file.as_str()),
            ("ProductName", opts.app_name),
            ("ProductVersion", ver_str),
        ] {
            if !v.is_empty() {
                pad4(&mut st);
                let child = build_string_entry(k, v);
                st.extend_from_slice(&child);
            }
        }
        let st_len = st.len() as u16;
        st[0..2].copy_from_slice(&st_len.to_le_bytes());

        // StringFileInfo
        let mut sfi = Vec::new();
        sfi.extend_from_slice(&0u16.to_le_bytes());
        sfi.extend_from_slice(&0u16.to_le_bytes());
        sfi.extend_from_slice(&1u16.to_le_bytes());
        push_wstr_null(&mut sfi, "StringFileInfo");
        pad4(&mut sfi);
        sfi.extend_from_slice(&st);
        let sfi_len = sfi.len() as u16;
        sfi[0..2].copy_from_slice(&sfi_len.to_le_bytes());

        // VarFileInfo / Translation
        let mut var_t = Vec::new();
        var_t.extend_from_slice(&0u16.to_le_bytes());
        var_t.extend_from_slice(&4u16.to_le_bytes()); // 4 bytes value
        var_t.extend_from_slice(&0u16.to_le_bytes()); // binary
        push_wstr_null(&mut var_t, "Translation");
        pad4(&mut var_t);
        var_t.extend_from_slice(&0x0409u16.to_le_bytes()); // English US
        var_t.extend_from_slice(&0x04B0u16.to_le_bytes()); // Unicode
        let vt_len = var_t.len() as u16;
        var_t[0..2].copy_from_slice(&vt_len.to_le_bytes());

        let mut vfi = Vec::new();
        vfi.extend_from_slice(&0u16.to_le_bytes());
        vfi.extend_from_slice(&0u16.to_le_bytes());
        vfi.extend_from_slice(&1u16.to_le_bytes());
        push_wstr_null(&mut vfi, "VarFileInfo");
        pad4(&mut vfi);
        vfi.extend_from_slice(&var_t);
        let vfi_len = vfi.len() as u16;
        vfi[0..2].copy_from_slice(&vfi_len.to_le_bytes());

        // Root VS_VERSION_INFO
        let mut root = Vec::new();
        root.extend_from_slice(&0u16.to_le_bytes()); // wLength
        root.extend_from_slice(&52u16.to_le_bytes()); // sizeof(VS_FIXEDFILEINFO)
        root.extend_from_slice(&0u16.to_le_bytes()); // binary
        push_wstr_null(&mut root, "VS_VERSION_INFO");
        pad4(&mut root);
        // VS_FIXEDFILEINFO (52 bytes)
        root.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
        root.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
        root.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
        root.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
        root.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
        root.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
        root.extend_from_slice(&0x3Fu32.to_le_bytes()); // dwFileFlagsMask
        root.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
        root.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // VOS_NT_WINDOWS32
        root.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // VFT_APP
        root.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
        root.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
        root.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS
        pad4(&mut root);
        root.extend_from_slice(&sfi);
        pad4(&mut root);
        root.extend_from_slice(&vfi);
        let root_len = root.len() as u16;
        root[0..2].copy_from_slice(&root_len.to_le_bytes());
        root
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn BeginUpdateResourceW(file_name: *const u16, delete_existing: i32) -> *mut c_void;
        fn UpdateResourceW(
            update_handle: *mut c_void,
            res_type: *const u16,
            res_name: *const u16,
            language: u16,
            data: *const c_void,
            data_size: u32,
        ) -> i32;
        fn EndUpdateResourceW(update_handle: *mut c_void, discard: i32) -> i32;
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn make_int_resource(id: usize) -> *const u16 {
        id as *const u16
    }

    struct IcoEntry {
        width: u8,
        height: u8,
        color_count: u8,
        reserved: u8,
        planes: u16,
        bit_count: u16,
        bytes_in_res: u32,
        image_offset: u32,
    }

    fn parse_ico(bytes: &[u8]) -> Result<Vec<IcoEntry>> {
        if bytes.len() < 6 {
            bail!("Invalid .ico file: too short");
        }
        let reserved = u16::from_le_bytes(bytes[0..2].try_into().unwrap());
        let img_type = u16::from_le_bytes(bytes[2..4].try_into().unwrap());
        let count = u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as usize;
        if reserved != 0 || img_type != 1 || count == 0 {
            bail!("Invalid .ico file header");
        }
        let needed = 6 + count * 16;
        if bytes.len() < needed {
            bail!("Truncated .ico directory");
        }

        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let off = 6 + i * 16;
            let bytes_in_res = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
            let image_offset = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
            let end = (image_offset as usize)
                .checked_add(bytes_in_res as usize)
                .context("ICO image offset overflow")?;
            if end > bytes.len() {
                bail!("Truncated .ico image data at entry {i}");
            }
            entries.push(IcoEntry {
                width: bytes[off],
                height: bytes[off + 1],
                color_count: bytes[off + 2],
                reserved: bytes[off + 3],
                planes: u16::from_le_bytes(bytes[off + 4..off + 6].try_into().unwrap()),
                bit_count: u16::from_le_bytes(bytes[off + 6..off + 8].try_into().unwrap()),
                bytes_in_res,
                image_offset,
            });
        }
        Ok(entries)
    }

    fn build_manifest_xml(app_name: &str, version: Option<&str>, uac_admin: bool) -> String {
        let level = if uac_admin {
            "requireAdministrator"
        } else {
            "asInvoker"
        };
        let filtered: String = app_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
            .collect();
        let safe_name = if filtered.is_empty() {
            "App".to_string()
        } else {
            filtered
        };
        let (v0, v1, v2, v3) = parse_ver_tuple(version.unwrap_or("1.0.0.0"));
        let ver = format!("{v0}.{v1}.{v2}.{v3}");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{ver}" processorArchitecture="*" name="PyBolt.{safe_name}" type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{level}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
</assembly>
"#
        )
    }

    pub fn apply_resources(exe_path: &Path, opts: &PePatchOptions<'_>) -> Result<()> {
        let wide_path = to_wide_null(exe_path.as_os_str());
        let handle = unsafe { BeginUpdateResourceW(wide_path.as_ptr(), 0) };
        if handle.is_null() {
            bail!(
                "BeginUpdateResourceW failed for {}: {}",
                exe_path.display(),
                std::io::Error::last_os_error()
            );
        }

        let result = (|| -> Result<()> {
            if let Some(icon_path) = opts.icon_path {
                let ico_bytes = fs::read(icon_path)
                    .with_context(|| format!("Failed to read icon {}", icon_path.display()))?;
                let entries = parse_ico(&ico_bytes)?;
                if entries.len() > 65534 {
                    bail!("Too many icon entries in {} (max 65534)", icon_path.display());
                }

                // Build GRPICONDIR (6 + 14 * N bytes).
                let mut group_dir = Vec::with_capacity(6 + entries.len() * 14);
                group_dir.extend_from_slice(&0u16.to_le_bytes()); // reserved
                group_dir.extend_from_slice(&1u16.to_le_bytes()); // type = icon
                group_dir.extend_from_slice(&(entries.len() as u16).to_le_bytes());

                for (idx, entry) in entries.iter().enumerate() {
                    let icon_id = idx + 1;
                    let start = entry.image_offset as usize;
                    let end = start + entry.bytes_in_res as usize;
                    let img_data = &ico_bytes[start..end];

                    let ok = unsafe {
                        UpdateResourceW(
                            handle,
                            make_int_resource(RT_ICON),
                            make_int_resource(icon_id),
                            LANG_NEUTRAL,
                            img_data.as_ptr() as *const c_void,
                            img_data.len() as u32,
                        )
                    };
                    if ok == 0 {
                        bail!("UpdateResourceW (RT_ICON #{icon_id}) failed");
                    }

                    group_dir.push(entry.width);
                    group_dir.push(entry.height);
                    group_dir.push(entry.color_count);
                    group_dir.push(entry.reserved);
                    group_dir.extend_from_slice(&entry.planes.to_le_bytes());
                    group_dir.extend_from_slice(&entry.bit_count.to_le_bytes());
                    group_dir.extend_from_slice(&entry.bytes_in_res.to_le_bytes());
                    group_dir.extend_from_slice(&(icon_id as u16).to_le_bytes());
                }

                let ok = unsafe {
                    UpdateResourceW(
                        handle,
                        make_int_resource(RT_GROUP_ICON),
                        make_int_resource(1),
                        LANG_NEUTRAL,
                        group_dir.as_ptr() as *const c_void,
                        group_dir.len() as u32,
                    )
                };
                if ok == 0 {
                    bail!("UpdateResourceW (RT_GROUP_ICON) failed");
                }
            }

            {
                let xml = build_manifest_xml(opts.app_name, opts.version, opts.uac_admin);
                let xml_bytes = xml.as_bytes();
                let ok = unsafe {
                    UpdateResourceW(
                        handle,
                        make_int_resource(RT_MANIFEST),
                        make_int_resource(1),
                        LANG_NEUTRAL,
                        xml_bytes.as_ptr() as *const c_void,
                        xml_bytes.len() as u32,
                    )
                };
                if ok == 0 {
                    bail!("UpdateResourceW (RT_MANIFEST) failed");
                }
            }

            if opts.version.is_some() || opts.company.is_some() || opts.description.is_some() {
                let ver_bytes = build_version_info(opts);
                let ok = unsafe {
                    UpdateResourceW(
                        handle,
                        make_int_resource(RT_VERSION),
                        make_int_resource(1),
                        0x0409,
                        ver_bytes.as_ptr() as *const c_void,
                        ver_bytes.len() as u32,
                    )
                };
                if ok == 0 {
                    bail!("UpdateResourceW (RT_VERSION) failed");
                }
            }

            if let Some(bmp) = opts.splash_bmp {
                const RT_RCDATA: usize = 10;
                const SPLASH_RES_ID: usize = 101;
                let ok = unsafe {
                    UpdateResourceW(
                        handle,
                        make_int_resource(RT_RCDATA),
                        make_int_resource(SPLASH_RES_ID),
                        LANG_NEUTRAL,
                        bmp.as_ptr() as *const c_void,
                        bmp.len() as u32,
                    )
                };
                if ok == 0 {
                    bail!("UpdateResourceW (RT_RCDATA splash) failed");
                }
            }

            Ok(())
        })();

        let discard = if result.is_err() { 1 } else { 0 };
        let end_ok = unsafe { EndUpdateResourceW(handle, discard) };
        result?;
        if end_ok == 0 {
            bail!(
                "EndUpdateResourceW failed for {}: {}",
                exe_path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }
}

/// Applies PE icon and UAC/version manifest resources to a Windows stub copy.
/// Must be called BEFORE appending the PyBolt overlay!
pub fn apply_pe_resources(exe_path: &Path, opts: &PePatchOptions<'_>) -> Result<()> {
    #[cfg(windows)]
    {
        win_pe::apply_resources(exe_path, opts)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, opts);
        Ok(())
    }
}

fn rva_to_offset(rva: u32, sections: &[(u32, u32, u32, u32)]) -> Option<usize> {
    for &(vsize, vaddr, rsize, rptr) in sections {
        let span = vsize.max(rsize);
        if rva >= vaddr && rva < vaddr.saturating_add(span) {
            let delta = rva - vaddr;
            if delta < rsize {
                return (rptr as usize).checked_add(delta as usize);
            }
        }
    }
    None
}

/// Parses the PE Import Directory (`IMAGE_IMPORT_DESCRIPTOR`) and returns lowercase DLL names.
#[cfg(test)]
pub fn parse_pe_imports(bytes: &[u8]) -> Vec<String> {
    let mut dlls = Vec::new();
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return dlls;
    }
    let Some(pe_off_u32) = bytes[0x3C..0x40].try_into().ok().map(u32::from_le_bytes) else {
        return dlls;
    };
    let pe_offset = pe_off_u32 as usize;
    let Some(opt_start) = pe_offset.checked_add(24) else {
        return dlls;
    };
    if opt_start > bytes.len() || &bytes[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return dlls;
    }

    let num_sections =
        u16::from_le_bytes(bytes[pe_offset + 6..pe_offset + 8].try_into().unwrap()) as usize;
    let opt_header_size =
        u16::from_le_bytes(bytes[pe_offset + 20..pe_offset + 22].try_into().unwrap()) as usize;
    let Some(sec_start) = opt_start.checked_add(opt_header_size) else {
        return dlls;
    };
    if sec_start > bytes.len() || opt_header_size < 2 {
        return dlls;
    }

    let magic = u16::from_le_bytes(bytes[opt_start..opt_start + 2].try_into().unwrap());
    let (num_rva_off, import_dir_off) = match magic {
        0x10B => (92usize, 104usize),  // PE32
        0x20B => (108usize, 120usize), // PE32+
        _ => return dlls,
    };
    if opt_header_size < import_dir_off + 8 {
        return dlls;
    }

    let num_rvas =
        u32::from_le_bytes(bytes[opt_start + num_rva_off..opt_start + num_rva_off + 4].try_into().unwrap());
    if num_rvas < 2 {
        return dlls;
    }
    let import_rva =
        u32::from_le_bytes(bytes[opt_start + import_dir_off..opt_start + import_dir_off + 4].try_into().unwrap());
    if import_rva == 0 {
        return dlls;
    }

    let Some(sec_end) = num_sections.checked_mul(40).and_then(|s| sec_start.checked_add(s)) else {
        return dlls;
    };
    if sec_end > bytes.len() {
        return dlls;
    }

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_start + i * 40;
        let vsize = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        let vaddr = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
        let rsize = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().unwrap());
        let rptr = u32::from_le_bytes(bytes[off + 20..off + 24].try_into().unwrap());
        sections.push((vsize, vaddr, rsize, rptr));
    }

    let Some(mut desc_off) = rva_to_offset(import_rva, &sections) else {
        return dlls;
    };

    for _ in 0..4096 {
        let Some(desc_end) = desc_off.checked_add(20) else {
            break;
        };
        if desc_end > bytes.len() {
            break;
        }
        let desc = &bytes[desc_off..desc_end];
        if desc.iter().all(|&b| b == 0) {
            break;
        }
        let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap());
        if name_rva == 0 {
            break;
        }
        if let Some(name_off) = rva_to_offset(name_rva, &sections) {
            if name_off < bytes.len() {
                let max_end = name_off.saturating_add(260).min(bytes.len());
                let slice = &bytes[name_off..max_end];
                if let Some(nul) = slice.iter().position(|&b| b == 0) {
                    if let Ok(s) = std::str::from_utf8(&slice[..nul]) {
                        dlls.push(s.to_ascii_lowercase());
                    }
                }
            }
        }
        desc_off = desc_end;
    }

    dlls
}

/// Reads only the PE headers and the section containing the Import Directory (instead of entire multi-MB DLLs).
pub fn parse_pe_imports_from_file(path: &Path) -> Vec<String> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    let mut dos = [0u8; 0x40];
    if f.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return Vec::new();
    }
    let pe_off = u32::from_le_bytes(dos[0x3C..0x40].try_into().unwrap()) as u64;
    if pe_off.checked_add(26).is_none_or(|e| e > file_len) {
        return Vec::new();
    }
    if f.seek(SeekFrom::Start(pe_off)).is_err() {
        return Vec::new();
    }
    let mut coff = [0u8; 24];
    if f.read_exact(&mut coff).is_err() || &coff[0..4] != b"PE\0\0" {
        return Vec::new();
    }
    let num_sections = u16::from_le_bytes(coff[6..8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(coff[20..22].try_into().unwrap()) as usize;
    if opt_size < 128 || num_sections == 0 || num_sections > 256 {
        return Vec::new();
    }
    let mut opt = vec![0u8; opt_size];
    if f.read_exact(&mut opt).is_err() {
        return Vec::new();
    }
    let magic = u16::from_le_bytes(opt[0..2].try_into().unwrap());
    let (num_rva_off, import_dir_off) = match magic {
        0x10B => (92usize, 104usize),
        0x20B => (108usize, 120usize),
        _ => return Vec::new(),
    };
    if opt_size < import_dir_off + 8 {
        return Vec::new();
    }
    let num_rvas = u32::from_le_bytes(opt[num_rva_off..num_rva_off + 4].try_into().unwrap());
    let import_rva = u32::from_le_bytes(opt[import_dir_off..import_dir_off + 4].try_into().unwrap());
    if num_rvas < 2 || import_rva == 0 {
        return Vec::new();
    }
    let mut sec_buf = vec![0u8; num_sections * 40];
    if f.read_exact(&mut sec_buf).is_err() {
        return Vec::new();
    }
    let mut target_sec: Option<(u32, u32, u32)> = None; // (vaddr, rsize, rptr)
    for i in 0..num_sections {
        let off = i * 40;
        let vsize = u32::from_le_bytes(sec_buf[off + 8..off + 12].try_into().unwrap());
        let vaddr = u32::from_le_bytes(sec_buf[off + 12..off + 16].try_into().unwrap());
        let rsize = u32::from_le_bytes(sec_buf[off + 16..off + 20].try_into().unwrap());
        let rptr = u32::from_le_bytes(sec_buf[off + 20..off + 24].try_into().unwrap());
        let span = vsize.max(rsize);
        if import_rva >= vaddr && import_rva < vaddr.saturating_add(span) && (import_rva - vaddr) < rsize {
            target_sec = Some((vaddr, rsize, rptr));
            break;
        }
    }
    let Some((vaddr, rsize, rptr)) = target_sec else {
        return Vec::new();
    };
    let read_len = (rsize as usize).min(4 * 1024 * 1024);
    if f.seek(SeekFrom::Start(rptr as u64)).is_err() {
        return Vec::new();
    }
    let mut sec_data = vec![0u8; read_len];
    if f.read_exact(&mut sec_data).is_err() {
        return Vec::new();
    }
    let sections = [(rsize, vaddr, rsize, 0u32)];
    let Some(mut desc_off) = rva_to_offset(import_rva, &sections) else {
        return Vec::new();
    };
    let mut dlls = Vec::new();
    for _ in 0..4096 {
        let Some(desc_end) = desc_off.checked_add(20) else {
            break;
        };
        if desc_end > sec_data.len() {
            break;
        }
        let desc = &sec_data[desc_off..desc_end];
        if desc.iter().all(|&b| b == 0) {
            break;
        }
        let name_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap());
        if name_rva == 0 {
            break;
        }
        if let Some(name_off) = rva_to_offset(name_rva, &sections) {
            if name_off < sec_data.len() {
                let max_end = name_off.saturating_add(260).min(sec_data.len());
                let slice = &sec_data[name_off..max_end];
                if let Some(nul) = slice.iter().position(|&b| b == 0) {
                    if let Ok(s) = std::str::from_utf8(&slice[..nul]) {
                        dlls.push(s.to_ascii_lowercase());
                    }
                }
            }
        }
        desc_off = desc_end;
    }
    dlls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_pe_subsystem_updates_gui_and_cui() {
        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");

        patch_pe_subsystem(&mut pe, true).unwrap();
        assert_eq!(u16::from_le_bytes([pe[0x80 + 92], pe[0x80 + 93]]), 2);

        patch_pe_subsystem(&mut pe, false).unwrap();
        assert_eq!(u16::from_le_bytes([pe[0x80 + 92], pe[0x80 + 93]]), 3);
    }

    #[test]
    fn parse_pe_imports_reads_dll_names() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");

        // COFF header: 1 section, optional header = 0xF0 (240 bytes)
        pe[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[0x80 + 20..0x80 + 22].copy_from_slice(&0x00F0u16.to_le_bytes());

        // OptionalHeader64 at 0x98
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        pe[opt + 120..opt + 124].copy_from_slice(&0x1000u32.to_le_bytes()); // Import Directory RVA
        pe[opt + 124..opt + 128].copy_from_slice(&60u32.to_le_bytes()); // Size

        // Section header at opt + 0xF0 = 0x188: VA=0x1000, RawPtr=0x200, RawSize=0x200
        let sec = opt + 0xF0;
        pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());

        // Import descriptors at 0x200 (RVA 0x1000)
        // Descriptor 0: Name RVA = 0x1040 (offset 0x240)
        pe[0x200 + 12..0x200 + 16].copy_from_slice(&0x1040u32.to_le_bytes());
        // Descriptor 1: Name RVA = 0x1050 (offset 0x250)
        pe[0x200 + 20 + 12..0x200 + 20 + 16].copy_from_slice(&0x1050u32.to_le_bytes());
        // Descriptor 2: zero terminator at 0x200 + 40

        pe[0x240..0x240 + 12].copy_from_slice(b"Qt6Core.dll\0");
        pe[0x250..0x250 + 11].copy_from_slice(b"Qt6Gui.dll\0");

        let imports = parse_pe_imports(&pe);
        assert_eq!(imports, vec!["qt6core.dll", "qt6gui.dll"]);
    }
}

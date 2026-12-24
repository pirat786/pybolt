//! Reversible x86-64 BCJ (Branch/Call/Jump) pre-compression filter applied strictly to
//! executable sections (`.text` / `IMAGE_SCN_MEM_EXECUTE` in PE64, `SHF_EXECINSTR` in ELF64).
//! Headers stay untouched so encoder and decoder deterministically find identical spans with
//! zero metadata overhead, restoring bit-for-bit identical signed binaries on disk.

/// Single-pass O(N) 24-bit x86/x86-64 BCJ converter with `last_skip_end` collision guard.
/// Preserves the top sign byte (0x00/0xFF) unchanged so encode and decode visit the exact
/// same positions with zero carry/boundary ambiguity (mathematically bijective on any input).
fn bcj_x86_transform(buf: &mut [u8], base_vaddr: u32, encode: bool) {
    if buf.len() < 5 {
        return;
    }
    let limit = buf.len() - 4;
    let mut last_skip_end = 0usize;
    let mut i = 0usize;
    while i < limit {
        let op = buf[i];
        if op == 0xE8 || op == 0xE9 {
            if i < last_skip_end {
                i += 1;
                continue;
            }
            let top = buf[i + 4];
            if top == 0x00 || top == 0xFF {
                let v24 = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], 0]);
                let ip24 = base_vaddr.wrapping_add((i + 5) as u32) & 0x00FF_FFFF;
                let out24 = if encode {
                    v24.wrapping_add(ip24) & 0x00FF_FFFF
                } else {
                    v24.wrapping_sub(ip24) & 0x00FF_FFFF
                };
                buf[i + 1] = out24 as u8;
                buf[i + 2] = (out24 >> 8) as u8;
                buf[i + 3] = (out24 >> 16) as u8;
                i += 5;
                continue;
            }
            last_skip_end = i + 5;
        }
        i += 1;
    }
}

fn find_pe_exec_sections(data: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return spans;
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    if pe_off.checked_add(24).is_none_or(|end| end > data.len()) {
        return spans;
    }
    if &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return spans;
    }
    let machine = u16::from_le_bytes(data[pe_off + 4..pe_off + 6].try_into().unwrap());
    // x86-64 (0x8664) only; x86-32 also uses 0xE8/0xE9 so we can allow 0x014C too,
    // but restricting to x86-64 / x86-32 avoids ARM64 PE binaries.
    if machine != 0x8664 && machine != 0x014C {
        return spans;
    }
    let num_sections = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let Some(sec_table_off) = pe_off.checked_add(24).and_then(|v| v.checked_add(opt_size)) else {
        return spans;
    };
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    for idx in 0..num_sections {
        let Some(off) = sec_table_off.checked_add(idx * 40) else {
            break;
        };
        if off + 40 > data.len() {
            break;
        }
        let size_raw = u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap()) as usize;
        let ptr_raw = u32::from_le_bytes(data[off + 20..off + 24].try_into().unwrap()) as usize;
        let chars = u32::from_le_bytes(data[off + 36..off + 40].try_into().unwrap());
        if (chars & IMAGE_SCN_MEM_EXECUTE) != 0
            && size_raw >= 16
            && ptr_raw > 0
            && ptr_raw.checked_add(size_raw).is_some_and(|end| end <= data.len())
        {
            spans.push((ptr_raw, ptr_raw + size_raw));
        }
    }
    spans
}

fn find_elf_exec_sections(data: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    // ELF64 little-endian header is 64 bytes.
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return spans;
    }
    // EI_CLASS = 2 (64-bit), EI_DATA = 1 (little-endian)
    if data[4] != 2 || data[5] != 1 {
        return spans;
    }
    let e_machine = u16::from_le_bytes(data[18..20].try_into().unwrap());
    // EM_X86_64 = 62, EM_386 = 3
    if e_machine != 62 && e_machine != 3 {
        return spans;
    }
    let e_shoff = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(data[58..60].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(data[60..62].try_into().unwrap()) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return spans;
    }
    const SHT_PROGBITS: u32 = 1;
    const SHF_EXECINSTR: u64 = 0x4;
    for idx in 0..e_shnum {
        let Some(off) = e_shoff.checked_add(idx * e_shentsize) else {
            break;
        };
        if off + 64 > data.len() {
            break;
        }
        let sh_type = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
        let sh_flags = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
        let sh_offset = u64::from_le_bytes(data[off + 24..off + 32].try_into().unwrap()) as usize;
        let sh_size = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap()) as usize;
        if sh_type == SHT_PROGBITS
            && (sh_flags & SHF_EXECINSTR) != 0
            && sh_size >= 16
            && sh_offset >= 64
            && sh_offset.checked_add(sh_size).is_some_and(|end| end <= data.len())
        {
            spans.push((sh_offset, sh_offset + sh_size));
        }
    }
    spans
}

/// Applies (`encode = true`) or reverses (`encode = false`) section-aware x86/x86-64 BCJ
/// filtering on PE or ELF executable sections in `buf`. Returns `true` if any section was filtered.
pub fn apply_bcj_sections(buf: &mut [u8], encode: bool) -> bool {
    let mut spans = find_pe_exec_sections(buf);
    if spans.is_empty() {
        spans = find_elf_exec_sections(buf);
    }
    if spans.is_empty() {
        return false;
    }
    for (start, end) in spans {
        bcj_x86_transform(&mut buf[start..end], start as u32, encode);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcj_pe64_round_trip_is_bit_identical() {
        let mut pe = vec![0u8; 0x300];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // OptionalHeader size
        let sec = 0x80 + 24 + 0xF0;
        pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        pe[sec + 16..sec + 20].copy_from_slice(&0x80u32.to_le_bytes()); // SizeOfRawData
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // MEM_EXECUTE

        // Simulate repeated relative calls to the same target inside .text
        let target: i32 = 0x260;
        for call_off in [0x210usize, 0x220, 0x230] {
            pe[call_off] = 0xE8;
            let rel = target - (call_off as i32 + 5);
            pe[call_off + 1..call_off + 5].copy_from_slice(&rel.to_le_bytes());
        }
        // Also put a 0xE9 JMP
        pe[0x240] = 0xE9;
        let rel_jmp = target - (0x240i32 + 5);
        pe[0x241..0x245].copy_from_slice(&rel_jmp.to_le_bytes());

        let original = pe.clone();
        assert!(apply_bcj_sections(&mut pe, true));
        assert_ne!(pe, original);
        assert!(apply_bcj_sections(&mut pe, false));
        assert_eq!(pe, original);
    }

    #[test]
    fn bcj_elf64_round_trip_is_bit_identical() {
        let mut elf = vec![0u8; 0x300];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        elf[40..48].copy_from_slice(&0x280u64.to_le_bytes()); // e_shoff
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum

        let sh = 0x280;
        elf[sh + 4..sh + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        elf[sh + 8..sh + 16].copy_from_slice(&0x6u64.to_le_bytes()); // SHF_ALLOC | SHF_EXECINSTR
        elf[sh + 24..sh + 32].copy_from_slice(&0x100u64.to_le_bytes()); // sh_offset
        elf[sh + 32..sh + 40].copy_from_slice(&0x80u64.to_le_bytes()); // sh_size

        for call_off in [0x110usize, 0x120, 0x130] {
            elf[call_off] = 0xE8;
            let rel = 0x150i32 - (call_off as i32 + 5);
            elf[call_off + 1..call_off + 5].copy_from_slice(&rel.to_le_bytes());
        }

        let original = elf.clone();
        assert!(apply_bcj_sections(&mut elf, true));
        assert_ne!(elf, original);
        assert!(apply_bcj_sections(&mut elf, false));
        assert_eq!(elf, original);
    }

    #[test]
    fn bcj_ignores_non_binaries() {
        let mut text = b"Hello world 0xE8 not a PE or ELF".to_vec();
        let orig = text.clone();
        assert!(!apply_bcj_sections(&mut text, true));
        assert_eq!(text, orig);
    }

    #[test]
    fn bcj_dense_fuzz_round_trip_is_bit_identical() {
        // Stress-test overlapping 0xE8/0xE9/0x00/0xFF patterns.
        let mut data = vec![0u8; 64 * 1024];
        let mut seed: u32 = 0x1234_5678;
        let palette = [0xE8u8, 0xE9, 0x00, 0xFF, 0x01, 0xFE, 0x48, 0x89];
        for b in &mut data {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = palette[((seed >> 24) as usize) % palette.len()];
        }
        let orig = data.clone();
        bcj_x86_transform(&mut data, 0x400, true);
        assert_ne!(data, orig);
        bcj_x86_transform(&mut data, 0x400, false);
        assert_eq!(data, orig);
    }
}

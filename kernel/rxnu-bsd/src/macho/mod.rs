#![forbid(unsafe_code)]

//! 100% Safe Rust 64-bit `Mach-O` (`0xFEEDFACF`) parser, validator, PIE ASLR VM loader,
//! ULEB128 `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) resolver, `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`,
//! `DYLD_CHAINED_PTR_64 = 2`) dynamic binder/rebaser, and `MH_EXECUTE` / `MH_DYLIB` / `MH_DYLINKER` builders.


mod parse_map_build;
pub use self::parse_map_build::*;

use crate::errno::{BsdResult, Errno};
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_mach::vm::TaskVmSpace;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_DYLINKER: u32 = 0x7;
pub const MH_PIE: u32 = 0x0020_0000;

pub const LC_UNIXTHREAD: u32 = 0x0000_0005;
pub const LC_LOAD_DYLIB: u32 = 0x0000_000C;
pub const LC_ID_DYLIB: u32 = 0x0000_000D;
pub const LC_LOAD_DYLINKER: u32 = 0x0000_000E;
pub const LC_SEGMENT_64: u32 = 0x0000_0019;
pub const LC_UUID: u32 = 0x0000_001B;
pub const LC_MAIN: u32 = 0x8000_0028;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

pub const DYLD_CHAINED_IMPORT: u32 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;

pub const X86_THREAD_STATE64_FLAVOR: u32 = 4;
pub const X86_THREAD_STATE64_COUNT: u32 = 42;

#[derive(Debug, Clone)]
pub struct MachSegment64 {
    pub segname: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: i32,
    pub initprot: i32,
    pub all_image_info_section: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Copy)]
pub struct LinkeditBlobRange {
    pub dataoff: u32,
    pub datasize: u32,
}

#[derive(Debug, Clone)]
pub struct ParsedMachO64 {
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<MachSegment64>,
    pub dylinker_path: Option<String>,
    pub loaded_dylibs: Vec<String>,
    pub exports_trie: Option<LinkeditBlobRange>,
    pub chained_fixups: Option<LinkeditBlobRange>,
    pub lc_main_entryoff: Option<u64>,
    pub lc_main_stacksize: u64,
    pub unixthread_rip: Option<u64>,
    pub uuid: Option<[u8; 16]>,
}

impl ParsedMachO64 {
    /// Returns `(section_vmaddr, section_size)` for `(__DATA_DIRTY, __all_image_info)`
    /// or `(__DATA, __all_image_info)` when present in the Mach-O image.
    pub fn all_image_info_section(&self) -> Option<(u64, u64)> {
        self.segments.iter().find_map(|s| s.all_image_info_section)
    }
}

fn read_u16_le(b: &[u8], off: usize) -> BsdResult<u16> {
    let s = b.get(off..off.saturating_add(2)).ok_or(Errno::Enoexec)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> BsdResult<u32> {
    let s = b.get(off..off.saturating_add(4)).ok_or(Errno::Enoexec)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> BsdResult<u64> {
    let s = b.get(off..off.saturating_add(8)).ok_or(Errno::Enoexec)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_segname16(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from(core::str::from_utf8(&b[..end]).unwrap_or(""))
}

/// Reads an unsigned LEB128 integer at `pos` inside `buf`, advancing `pos`.
pub fn read_uleb128(buf: &[u8], pos: &mut usize) -> BsdResult<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 64 {
            return Err(Errno::Enoexec);
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift == 63 && (byte & 0x7F) > 1 {
            return Err(Errno::Enoexec);
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

/// Appends `val` encoded as unsigned LEB128 into `out`.
pub fn write_uleb128(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Resolves `symbol_name` (e.g. `"_puts"`) inside a Mach-O `LC_DYLD_EXPORTS_TRIE` ULEB128 Radix-Trie,
/// returning the exported symbol's offset relative to `mh_header_vaddr`!
pub fn lookup_exports_trie(trie: &[u8], symbol_name: &str) -> BsdResult<Option<u64>> {
    if trie.is_empty() {
        return Ok(None);
    }
    let target = symbol_name.as_bytes();
    let mut matched = 0usize;
    let mut node_off = 0usize;

    for _depth in 0..64 {
        if node_off >= trie.len() {
            return Err(Errno::Enoexec);
        }
        let mut p = node_off;
        let term_size = read_uleb128(trie, &mut p)? as usize;
        let term_start = p;
        if matched == target.len() {
            if term_size == 0 {
                return Ok(None);
            }
            let _flags = read_uleb128(trie, &mut p)?;
            let sym_offset = read_uleb128(trie, &mut p)?;
            return Ok(Some(sym_offset));
        }
        p = term_start.checked_add(term_size).ok_or(Errno::Enoexec)?;
        if p >= trie.len() {
            return Err(Errno::Enoexec);
        }
        let child_count = trie[p] as usize;
        p += 1;

        let mut next_node = None;
        for _ in 0..child_count {
            let edge_start = p;
            while p < trie.len() && trie[p] != 0 {
                p += 1;
            }
            if p >= trie.len() {
                return Err(Errno::Enoexec);
            }
            let edge = &trie[edge_start..p];
            p += 1; // skip NUL
            let child_off = read_uleb128(trie, &mut p)? as usize;

            let rem = &target[matched..];
            if rem.starts_with(edge) {
                matched += edge.len();
                next_node = Some(child_off);
                break;
            }
        }
        match next_node {
            Some(off) => node_off = off,
            None => return Ok(None),
        }
    }
    Err(Errno::Enoexec)
}

/// Encodes `(symbol_name, image_offset)` pairs into a flat 2-level Apple `LC_DYLD_EXPORTS_TRIE` ULEB128 Radix-Trie
/// (Root node -> direct edge per exported symbol -> terminal leaf node)!
pub fn encode_exports_trie(exports: &[(&str, u64)]) -> Vec<u8> {
    assert!(exports.len() <= 255);
    let mut sorted: Vec<(&str, u64)> = exports.to_vec();
    sorted.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
    // First pre-build each leaf node (`term_size`, `flags = 0`, `sym_offset`, `child_count = 0`)
    let mut leaf_blobs: Vec<Vec<u8>> = Vec::with_capacity(sorted.len());
    for &(_, sym_off) in &sorted {
        let mut info = Vec::new();
        write_uleb128(&mut info, 0); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
        write_uleb128(&mut info, sym_off);
        let mut leaf = Vec::new();
        write_uleb128(&mut leaf, info.len() as u64);
        leaf.extend_from_slice(&info);
        leaf.push(0); // child_count = 0
        leaf_blobs.push(leaf);
    }

    // Iteratively compute exact root size so ULEB128 child offsets stabilize cleanly!
    let mut root_size = 2usize; // initial estimate
    for _ in 0..4 {
        let mut cur_root = Vec::new();
        cur_root.push(0); // root terminal_size = 0
        cur_root.push(sorted.len() as u8);
        let mut leaf_cursor = root_size;
        for (i, &(name, _)) in sorted.iter().enumerate() {
            cur_root.extend_from_slice(name.as_bytes());
            cur_root.push(0);
            write_uleb128(&mut cur_root, leaf_cursor as u64);
            leaf_cursor += leaf_blobs[i].len();
        }
        if cur_root.len() == root_size {
            for leaf in leaf_blobs {
                cur_root.extend_from_slice(&leaf);
            }
            while (cur_root.len() & 7) != 0 {
                cur_root.push(0);
            }
            return cur_root;
        }
        root_size = cur_root.len();
    }
    Vec::new()
}

/// Loaded `MH_DYLIB` instance providing its mapped base VA and raw `LC_DYLD_EXPORTS_TRIE` slice.
pub struct LoadedDylibExports<'a> {
    pub mh_header_vaddr: u64,
    pub exports_trie: &'a [u8],
}

/// Walks `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64 = 2`) in `exe_bytes` and patches every
/// rebase & cross-dylib symbol bind pointer inside `vm`! Returns `(binds_applied, rebases_applied)`.
pub fn apply_chained_fixups_in_vm(
    exe_bytes: &[u8],
    parsed_exe: &ParsedMachO64,
    exe_header_va: u64,
    exe_slide: u64,
    dylibs: &[LoadedDylibExports<'_>],
    vm: &mut TaskVmSpace,
) -> BsdResult<(usize, usize)> {
    let Some(cf_range) = parsed_exe.chained_fixups else {
        return Ok((0, 0));
    };
    let cf_start = cf_range.dataoff as usize;
    let cf_end = cf_start
        .checked_add(cf_range.datasize as usize)
        .ok_or(Errno::Enoexec)?;
    let cf = exe_bytes.get(cf_start..cf_end).ok_or(Errno::Enoexec)?;
    if cf.len() < 28 {
        return Err(Errno::Enoexec);
    }

    let starts_offset = read_u32_le(cf, 4)? as usize;
    let imports_offset = read_u32_le(cf, 8)? as usize;
    let symbols_offset = read_u32_le(cf, 12)? as usize;
    let imports_count = read_u32_le(cf, 16)? as usize;
    let imports_format = read_u32_le(cf, 20)?;
    if imports_format != DYLD_CHAINED_IMPORT {
        return Err(Errno::Enoexec);
    }

    // Parse `imports` table (`[u32; imports_count]`: bits 0..8 = lib_ordinal, bit 8 = weak, bits 9..32 = name_offset)
    let imp_bytes = imports_count.checked_mul(4).ok_or(Errno::Enoexec)?;
    if imports_offset.checked_add(imp_bytes).map_or(true, |e| e > cf.len()) {
        return Err(Errno::Enoexec);
    }
    let mut resolved_imports = Vec::with_capacity(imports_count);
    for idx in 0..imports_count {
        let raw_imp = read_u32_le(cf, imports_offset + idx * 4)?;
        let lib_ord = (raw_imp & 0xFF) as usize;
        let name_off = (raw_imp >> 9) as usize;
        let sym_slice = cf.get(symbols_offset + name_off..).ok_or(Errno::Enoexec)?;
        let nul = sym_slice
            .iter()
            .position(|&b| b == 0)
            .ok_or(Errno::Enoexec)?;
        let sym_name = core::str::from_utf8(&sym_slice[..nul]).map_err(|_| Errno::Enoexec)?;
        if lib_ord == 0 || lib_ord > dylibs.len() {
            return Err(Errno::Enoexec);
        }
        let dylib = &dylibs[lib_ord - 1];
        let sym_rel = lookup_exports_trie(dylib.exports_trie, sym_name)?.ok_or(Errno::Enoexec)?;
        resolved_imports.push(dylib.mh_header_vaddr.wrapping_add(sym_rel));
    }

    // Walk `dyld_chained_starts_in_image`
    let seg_count = read_u32_le(cf, starts_offset)? as usize;
    let mut binds = 0usize;
    let mut rebases = 0usize;

    for seg_idx in 0..seg_count {
        let seg_info_rel = read_u32_le(cf, starts_offset + 4 + seg_idx * 4)? as usize;
        if seg_info_rel == 0 {
            continue;
        }
        let s_off = starts_offset + seg_info_rel;
        let page_size = read_u16_le(cf, s_off + 4)? as u64;
        let ptr_fmt = read_u16_le(cf, s_off + 6)?;
        let segment_offset = read_u64_le(cf, s_off + 8)?;
        let page_count = read_u16_le(cf, s_off + 20)? as usize;
        if ptr_fmt != DYLD_CHAINED_PTR_64 || page_size == 0 {
            return Err(Errno::Enoexec);
        }

        for p_idx in 0..page_count {
            let page_start = read_u16_le(cf, s_off + 22 + p_idx * 2)?;
            if page_start == DYLD_CHAINED_PTR_START_NONE {
                continue;
            }
            let page_va = exe_header_va + segment_offset + (p_idx as u64) * page_size;
            let mut cur_va = page_va + (page_start as u64);

            for _hop in 0..1024 {
                let raw_bytes = vm
                    .read_user_bytes(cur_va, 8)
                    .map_err(Errno::from_kern_return)?;
                let raw_val = u64::from_le_bytes(raw_bytes.try_into().unwrap());
                let is_bind = (raw_val >> 63) != 0;
                let next_stride = ((raw_val >> 51) & 0xFFF) * 4;

                let patched = if is_bind {
                    let ord = (raw_val & 0xFF_FFFF) as usize;
                    let addend = (raw_val >> 24) & 0xFF;
                    let target = *resolved_imports.get(ord).ok_or(Errno::Enoexec)?;
                    binds += 1;
                    target.wrapping_add(addend)
                } else {
                    let target = raw_val & 0x000F_FFFF_FFFF;
                    let high8 = ((raw_val >> 36) & 0xFF) << 56;
                    rebases += 1;
                    (high8 | target).wrapping_add(exe_slide)
                };

                vm.write_user_bytes(cur_va, &patched.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;

                if next_stride == 0 {
                    break;
                }
                cur_va += next_stride;
            }
        }
    }

    Ok((binds, rebases))
}

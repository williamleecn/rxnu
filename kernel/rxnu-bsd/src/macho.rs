//! 100% Safe Rust 64-bit `Mach-O` (`0xFEEDFACF`) parser, validator, PIE ASLR VM loader,
//! ULEB128 `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) resolver, `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`,
//! `DYLD_CHAINED_PTR_64 = 2`) dynamic binder/rebaser, and `MH_EXECUTE` / `MH_DYLIB` / `MH_DYLINKER` builders.

use crate::errno::{BsdResult, Errno};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloc::sync::Arc;
use rxnu_mach::vm::{FilePageSource, TaskVmSpace, VmProt};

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

/// Parses and validates a 64-bit `x86_64` `Mach-O` image (`mach_header_64` + load commands).
pub fn parse_macho64(raw_bytes: &[u8]) -> BsdResult<ParsedMachO64> {
    let bytes = crate::mach_fat::unwrap_fat_macho_bytes(raw_bytes)?;
    if bytes.len() < 32 {
        return Err(Errno::Enoexec);
    }
    let magic = read_u32_le(bytes, 0)?;
    let cputype = read_u32_le(bytes, 4)?;
    let _cpusubtype = read_u32_le(bytes, 8)?;
    let filetype = read_u32_le(bytes, 12)?;
    let ncmds = read_u32_le(bytes, 16)? as usize;
    let sizeofcmds = read_u32_le(bytes, 20)? as usize;
    let flags = read_u32_le(bytes, 24)?;

    if magic != MH_MAGIC_64 || cputype != CPU_TYPE_X86_64 {
        return Err(Errno::Enoexec);
    }
    if 32usize.saturating_add(sizeofcmds) > bytes.len() || ncmds > 256 {
        return Err(Errno::Enoexec);
    }

    let mut segments = Vec::new();
    let mut dylinker_path = None;
    let mut loaded_dylibs = Vec::new();
    let mut exports_trie = None;
    let mut chained_fixups = None;
    let mut lc_main_entryoff = None;
    let mut lc_main_stacksize = 0u64;
    let mut unixthread_rip = None;
    let mut uuid = None;

    let mut pos = 32usize;
    let cmds_end = 32 + sizeofcmds;
    for _ in 0..ncmds {
        if pos + 8 > cmds_end {
            return Err(Errno::Enoexec);
        }
        let cmd = read_u32_le(bytes, pos)?;
        let cmdsize = read_u32_le(bytes, pos + 4)? as usize;
        if cmdsize < 8 || pos + cmdsize > cmds_end {
            return Err(Errno::Enoexec);
        }
        let lc_slice = &bytes[pos..pos + cmdsize];

        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(Errno::Enoexec);
                }
                let segname = parse_segname16(&lc_slice[8..24]);
                let vmaddr = read_u64_le(lc_slice, 24)?;
                let vmsize = read_u64_le(lc_slice, 32)?;
                let fileoff = read_u64_le(lc_slice, 40)?;
                let filesize = read_u64_le(lc_slice, 48)?;
                let maxprot = read_u32_le(lc_slice, 56)? as i32;
                let initprot = read_u32_le(lc_slice, 60)? as i32;
                let nsects = read_u32_le(lc_slice, 64)? as usize;
                let mut all_image_info_section = None;
                if (segname == "__DATA_DIRTY" || segname == "__DATA") && nsects <= 256 {
                    for s_idx in 0..nsects {
                        let s_off = 72 + s_idx * 80;
                        if s_off + 80 > lc_slice.len() {
                            break;
                        }
                        if parse_segname16(&lc_slice[s_off..s_off + 16]) == "__all_image_info" {
                            let sec_va = read_u64_le(lc_slice, s_off + 32)?;
                            let sec_sz = read_u64_le(lc_slice, s_off + 40)?;
                            if sec_sz > 0 {
                                all_image_info_section = Some((sec_va, sec_sz));
                                break;
                            }
                        }
                    }
                }
                segments.push(MachSegment64 {
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
                    all_image_info_section,
                });
            }
            LC_LOAD_DYLINKER => {
                if cmdsize < 12 {
                    return Err(Errno::Enoexec);
                }
                let name_off = read_u32_le(lc_slice, 8)? as usize;
                if name_off >= cmdsize {
                    return Err(Errno::Enoexec);
                }
                let raw_str = &lc_slice[name_off..];
                let end = raw_str.iter().position(|&c| c == 0).unwrap_or(raw_str.len());
                let s = core::str::from_utf8(&raw_str[..end]).map_err(|_| Errno::Enoexec)?;
                dylinker_path = Some(String::from(s));
            }
            LC_LOAD_DYLIB => {
                if cmdsize < 24 {
                    return Err(Errno::Enoexec);
                }
                let name_off = read_u32_le(lc_slice, 8)? as usize;
                if name_off >= cmdsize {
                    return Err(Errno::Enoexec);
                }
                let raw_str = &lc_slice[name_off..];
                let end = raw_str.iter().position(|&c| c == 0).unwrap_or(raw_str.len());
                let s = core::str::from_utf8(&raw_str[..end]).map_err(|_| Errno::Enoexec)?;
                loaded_dylibs.push(String::from(s));
            }
            LC_DYLD_EXPORTS_TRIE => {
                if cmdsize < 16 {
                    return Err(Errno::Enoexec);
                }
                exports_trie = Some(LinkeditBlobRange {
                    dataoff: read_u32_le(lc_slice, 8)?,
                    datasize: read_u32_le(lc_slice, 12)?,
                });
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if cmdsize < 16 {
                    return Err(Errno::Enoexec);
                }
                chained_fixups = Some(LinkeditBlobRange {
                    dataoff: read_u32_le(lc_slice, 8)?,
                    datasize: read_u32_le(lc_slice, 12)?,
                });
            }
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(Errno::Enoexec);
                }
                lc_main_entryoff = Some(read_u64_le(lc_slice, 8)?);
                lc_main_stacksize = read_u64_le(lc_slice, 16)?;
            }
            LC_UNIXTHREAD => {
                if cmdsize < 16 + 168 {
                    return Err(Errno::Enoexec);
                }
                let flavor = read_u32_le(lc_slice, 8)?;
                if flavor != X86_THREAD_STATE64_FLAVOR {
                    return Err(Errno::Enoexec);
                }
                unixthread_rip = Some(read_u64_le(lc_slice, 16 + 16 * 8)?);
            }
            LC_UUID => {
                if cmdsize >= 24 {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&lc_slice[8..24]);
                    uuid = Some(u);
                }
            }
            _ => {}
        }
        pos += cmdsize;
    }

    Ok(ParsedMachO64 {
        filetype,
        flags,
        segments,
        dylinker_path,
        loaded_dylibs,
        exports_trie,
        chained_fixups,
        lc_main_entryoff,
        lc_main_stacksize,
        unixthread_rip,
        uuid,
    })
}

#[derive(Debug, Clone)]
pub struct LoadedMachImage {
    pub mh_header_vaddr: u64,
    pub slide: u64,
    pub direct_entry_rip: Option<u64>,
    pub dylinker_path: Option<String>,
}

/// Parses a 64-bit `x86_64` `Mach-O` header & load commands by reading only up to the first `32 KiB`
/// from `source` (`0` full-file heap allocation!).
pub fn parse_macho64_from_source(source: &Arc<dyn FilePageSource>) -> BsdResult<ParsedMachO64> {
    let file_len = source.file_len() as usize;
    if file_len < 32 {
        return Err(Errno::Enoexec);
    }
    let probe_len = file_len.min(32 * 1024);
    let mut hdr_buf = vec![0u8; probe_len];
    let got = source
        .read_at(0, &mut hdr_buf)
        .map_err(Errno::from_kern_return)?;
    hdr_buf.truncate(got);
    parse_macho64(&hdr_buf)
}

/// Maps a 64-bit `Mach-O` (`MH_EXECUTE` or Apple's 6-segment `MH_DYLINKER` `/usr/lib/dyld`) into `vm`
/// using 100% demand-paged `FilePageSource` VMAs (`0` physical frames pre-allocated, `0` kernel modification
/// of `__DATA` chained pointer slots, automatic BSS tail zero-fill, and `GLOBAL_FILE_PAGE_CACHE` sharing)!
pub fn map_macho64_lazy_from_source(
    source: &Arc<dyn FilePageSource>,
    parsed: &ParsedMachO64,
    vm: &mut TaskVmSpace,
    pie_slide: u64,
) -> BsdResult<LoadedMachImage> {
    if (pie_slide & 0xFFF) != 0 {
        return Err(Errno::Einval);
    }
    let slide = if (parsed.flags & MH_PIE) != 0
        || parsed.filetype == MH_DYLINKER
        || parsed.filetype == MH_DYLIB
    {
        pie_slide
    } else {
        0
    };

    let file_len = source.file_len();
    let mut mh_header_vaddr = None;

    for seg in &parsed.segments {
        if seg.segname == "__PAGEZERO" || seg.vmsize == 0 {
            continue;
        }
        if seg.fileoff.saturating_add(seg.filesize) > file_len || seg.filesize > seg.vmsize {
            return Err(Errno::Enoexec);
        }
        let target_va = seg.vmaddr.checked_add(slide).ok_or(Errno::Enoexec)?;
        let prot = VmProt::from_mach_prot(seg.initprot & 0x07).map_err(Errno::from_kern_return)?;

        if seg.fileoff == 0 && seg.filesize >= 32 {
            mh_header_vaddr = Some(target_va);
        }

        if prot.is_none() || seg.filesize == 0 {
            vm.map_mmap_anonymous_lazy(target_va, true, seg.vmsize as usize, prot)
                .map_err(Errno::from_kern_return)?;
        } else {
            vm.map_mmap_file_lazy(
                target_va,
                true,
                seg.vmsize as usize,
                prot,
                Arc::clone(source),
                seg.fileoff,
                seg.filesize,
            )
            .map_err(Errno::from_kern_return)?;
        }
    }

    let header_va = mh_header_vaddr.ok_or(Errno::Enoexec)?;
    let direct_entry_rip = if let Some(ut_rip) = parsed.unixthread_rip {
        Some(ut_rip.wrapping_add(slide))
    } else if parsed.dylinker_path.is_none() {
        parsed.lc_main_entryoff.map(|off| header_va.wrapping_add(off))
    } else {
        None
    };

    Ok(LoadedMachImage {
        mh_header_vaddr: header_va,
        slide,
        direct_entry_rip,
        dylinker_path: parsed.dylinker_path.clone(),
    })
}

pub fn map_macho64_into_vm(
    bytes: &[u8],
    parsed: &ParsedMachO64,
    vm: &mut TaskVmSpace,
    pie_slide: u64,
) -> BsdResult<LoadedMachImage> {
    if (pie_slide & 0xFFF) != 0 {
        return Err(Errno::Einval);
    }
    let slide = if (parsed.flags & MH_PIE) != 0
        || parsed.filetype == MH_DYLINKER
        || parsed.filetype == MH_DYLIB
    {
        pie_slide
    } else {
        0
    };

    let mut mh_header_vaddr = None;

    for seg in &parsed.segments {
        if seg.segname == "__PAGEZERO" || seg.initprot == 0 || seg.vmsize == 0 {
            continue;
        }
        let f_off = seg.fileoff as usize;
        let f_sz = seg.filesize as usize;
        if f_off.saturating_add(f_sz) > bytes.len() || seg.filesize > seg.vmsize {
            return Err(Errno::Enoexec);
        }
        let target_va = seg.vmaddr.checked_add(slide).ok_or(Errno::Enoexec)?;
        let prot = VmProt::from_mach_prot(seg.initprot).map_err(Errno::from_kern_return)?;

        if seg.fileoff == 0 && seg.filesize >= 32 {
            mh_header_vaddr = Some(target_va);
        }

        vm.map_fixed_range(
            target_va,
            seg.vmsize as usize,
            &bytes[f_off..f_off + f_sz],
            prot,
        )
        .map_err(Errno::from_kern_return)?;
    }

    let header_va = mh_header_vaddr.ok_or(Errno::Enoexec)?;
    let direct_entry_rip = if let Some(ut_rip) = parsed.unixthread_rip {
        Some(ut_rip.wrapping_add(slide))
    } else if parsed.dylinker_path.is_none() {
        parsed.lc_main_entryoff.map(|off| header_va.wrapping_add(off))
    } else {
        None
    };

    Ok(LoadedMachImage {
        mh_header_vaddr: header_va,
        slide,
        direct_entry_rip,
        dylinker_path: parsed.dylinker_path.clone(),
    })
}

fn write_seg64_cmd(
    out: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: i32,
    initprot: i32,
) {
    out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out.extend_from_slice(&72u32.to_le_bytes());
    let mut name_buf = [0u8; 16];
    let nb = name.as_bytes();
    let n = nb.len().min(16);
    name_buf[..n].copy_from_slice(&nb[..n]);
    out.extend_from_slice(&name_buf);
    out.extend_from_slice(&vmaddr.to_le_bytes());
    out.extend_from_slice(&vmsize.to_le_bytes());
    out.extend_from_slice(&fileoff.to_le_bytes());
    out.extend_from_slice(&filesize.to_le_bytes());
    out.extend_from_slice(&(maxprot as u32).to_le_bytes());
    out.extend_from_slice(&(initprot as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
}

pub fn build_macho64_dylinker(base_va: u64, text_code_at_0x200: &[u8], data_page: &[u8]) -> Vec<u8> {
    let mut cmds = Vec::new();
    write_seg64_cmd(&mut cmds, "__TEXT", base_va, 0x1000, 0, 0x1000, 5, 5);
    write_seg64_cmd(
        &mut cmds,
        "__DATA",
        base_va + 0x1000,
        0x1000,
        0x1000,
        0x1000,
        3,
        3,
    );

    cmds.extend_from_slice(&LC_UNIXTHREAD.to_le_bytes());
    cmds.extend_from_slice(&184u32.to_le_bytes());
    cmds.extend_from_slice(&X86_THREAD_STATE64_FLAVOR.to_le_bytes());
    cmds.extend_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
    for reg_idx in 0..21 {
        let val = if reg_idx == 16 { base_va + 0x200 } else { 0u64 };
        cmds.extend_from_slice(&val.to_le_bytes());
    }

    let mut image = vec![0u8; 0x2000];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_DYLINKER.to_le_bytes());
    image[16..20].copy_from_slice(&3u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&0u32.to_le_bytes());
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    assert!(32 + cmds.len() <= 0x200);
    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}

pub fn build_macho64_pie_executable(
    dylinker: &str,
    text_code_at_0x200: &[u8],
    data_page: &[u8],
    uuid: [u8; 16],
) -> Vec<u8> {
    let base_va: u64 = 0x0000_0001_0000_0000;
    let mut cmds = Vec::new();
    write_seg64_cmd(&mut cmds, "__PAGEZERO", 0, base_va, 0, 0, 0, 0);
    write_seg64_cmd(&mut cmds, "__TEXT", base_va, 0x1000, 0, 0x1000, 5, 5);
    write_seg64_cmd(
        &mut cmds,
        "__DATA",
        base_va + 0x1000,
        0x2000,
        0x1000,
        0x1000,
        3,
        3,
    );

    let dl_bytes = dylinker.as_bytes();
    let dl_cmdsize = (12 + dl_bytes.len() + 1 + 7) & !7;
    let mut dl_cmd = vec![0u8; dl_cmdsize];
    dl_cmd[0..4].copy_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    dl_cmd[4..8].copy_from_slice(&(dl_cmdsize as u32).to_le_bytes());
    dl_cmd[8..12].copy_from_slice(&12u32.to_le_bytes());
    dl_cmd[12..12 + dl_bytes.len()].copy_from_slice(dl_bytes);
    cmds.extend_from_slice(&dl_cmd);

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid);

    cmds.extend_from_slice(&LC_MAIN.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x200u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());

    let mut image = vec![0u8; 0x2000];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    image[16..20].copy_from_slice(&6u32.to_le_bytes());
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&MH_PIE.to_le_bytes());
    assert!(32 + cmds.len() <= 0x200);
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}

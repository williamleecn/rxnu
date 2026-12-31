#![forbid(unsafe_code)]

//! 64-bit `Mach-O` Header/Load-Command Parser, Lazy/Eager VM Segment Mappers & Synthetic Image Builders.

#[path = "parse_map_build_p64.rs"]
mod parse_map_build_p64;
pub use self::parse_map_build_p64::*;

use super::*;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_mach::vm::{FilePageSource, VmProt};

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
    if 32usize.saturating_add(sizeofcmds) > bytes.len() || ncmds > 1024 {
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
        if cmdsize < 8 || pos.checked_add(cmdsize).map_or(true, |e| e > cmds_end) {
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
                if vmsize > 0 && segname != "__PAGEZERO" {
                    let seg_end = vmaddr.checked_add(vmsize).ok_or(Errno::Enoexec)?;
                    if segments.iter().any(|s: &MachSegment64| {
                        s.vmsize > 0
                            && s.segname != "__PAGEZERO"
                            && vmaddr < s.vmaddr.saturating_add(s.vmsize)
                            && seg_end > s.vmaddr
                    }) {
                        return Err(Errno::Enoexec);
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

/// Parses a 64-bit `x86_64` `Mach-O` header & load commands by reading the header prefix
/// (32 KiB fast path, dynamically extending up to 128 KiB when `sizeofcmds` exceeds 32 KiB)
/// from `source` (`0` full-file heap allocation!).
pub fn parse_macho64_from_source(source: &Arc<dyn FilePageSource>) -> BsdResult<ParsedMachO64> {
    let file_len = source.file_len() as usize;
    if file_len < 32 {
        return Err(Errno::Enoexec);
    }
    let probe_len = file_len.min(32 * 1024);
    let mut hdr_buf = vec![0u8; probe_len];
    let mut got = source
        .read_at(0, &mut hdr_buf)
        .map_err(Errno::from_kern_return)?;
    if got >= 24 && read_u32_le(&hdr_buf, 0).ok() == Some(MH_MAGIC_64) {
        let sizeofcmds = read_u32_le(&hdr_buf, 20).unwrap_or(0) as usize;
        let needed = 32usize
            .saturating_add(sizeofcmds)
            .min(file_len)
            .min(128 * 1024);
        if needed > got {
            hdr_buf.resize(needed, 0);
            while got < needed {
                let extra = source
                    .read_at(got as u64, &mut hdr_buf[got..needed])
                    .map_err(Errno::from_kern_return)?;
                if extra == 0 {
                    break;
                }
                got += extra;
            }
        }
    }
    hdr_buf.truncate(got);
    if hdr_buf.len() >= 24 {
        let sizeofcmds = u32::from_le_bytes([hdr_buf[20], hdr_buf[21], hdr_buf[22], hdr_buf[23]]) as usize;
        let needed = 32usize.saturating_add(sizeofcmds);
        if needed > hdr_buf.len() && needed <= 512 * 1024 && file_len >= needed {
            hdr_buf.resize(needed, 0);
            let got2 = source.read_at(0, &mut hdr_buf).map_err(Errno::from_kern_return)?;
            hdr_buf.truncate(got2);
        }
    }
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
    let mut mapped_ranges: Vec<(u64, u64)> = Vec::with_capacity(parsed.segments.len());

    for seg in &parsed.segments {
        if seg.segname == "__PAGEZERO" || seg.vmsize == 0 {
            continue;
        }
        if seg.fileoff.checked_add(seg.filesize).map_or(true, |e| e > file_len) || seg.filesize > seg.vmsize {
            return Err(Errno::Enoexec);
        }
        let target_va = seg.vmaddr.checked_add(slide).ok_or(Errno::Enoexec)?;
        let seg_end = target_va.checked_add(seg.vmsize).ok_or(Errno::Enoexec)?;
        if seg_end > 0x0000_8000_0000_0000
            || mapped_ranges.iter().any(|&(s, e)| target_va < e && seg_end > s)
        {
            return Err(Errno::Enoexec);
        }
        mapped_ranges.push((target_va, seg_end));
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

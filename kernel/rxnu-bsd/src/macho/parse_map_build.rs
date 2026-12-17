#![forbid(unsafe_code)]

//! 64-bit `Mach-O` Header/Load-Command Parser, Lazy/Eager VM Segment Mappers & Synthetic Image Builders.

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

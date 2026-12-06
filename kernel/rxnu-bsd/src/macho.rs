//! 100% Safe Rust 64-bit `Mach-O` (`0xFEEDFACF`) parser, validator, PIE ASLR VM loader,
//! and binary builder (`xnu/EXTERNAL_HEADERS/mach-o/loader.h` & `xnu/bsd/kern/mach_loader.c`).

use crate::errno::{BsdResult, Errno};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_mach::vm::{TaskVmSpace, VmProt};

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_DYLINKER: u32 = 0x7;
pub const MH_PIE: u32 = 0x0020_0000;

pub const LC_UNIXTHREAD: u32 = 0x0000_0005;
pub const LC_LOAD_DYLINKER: u32 = 0x0000_000E;
pub const LC_SEGMENT_64: u32 = 0x0000_0019;
pub const LC_UUID: u32 = 0x0000_001B;
pub const LC_MAIN: u32 = 0x8000_0028;

/// x86_64 thread state flavor (`x86_THREAD_STATE64 = 4`, count = `42` `u32`s = 168 bytes).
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
}

#[derive(Debug, Clone)]
pub struct ParsedMachO64 {
    pub filetype: u32,
    pub flags: u32,
    pub segments: Vec<MachSegment64>,
    pub dylinker_path: Option<String>,
    pub lc_main_entryoff: Option<u64>,
    pub lc_main_stacksize: u64,
    pub unixthread_rip: Option<u64>,
    pub uuid: Option<[u8; 16]>,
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

/// Parses and validates a 64-bit `x86_64` `Mach-O` image (`mach_header_64` + load commands).
pub fn parse_macho64(bytes: &[u8]) -> BsdResult<ParsedMachO64> {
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
                segments.push(MachSegment64 {
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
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
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(Errno::Enoexec);
                }
                lc_main_entryoff = Some(read_u64_le(lc_slice, 8)?);
                lc_main_stacksize = read_u64_le(lc_slice, 16)?;
            }
            LC_UNIXTHREAD => {
                // Header: cmd(4), cmdsize(4), flavor(4), count(4), then x86_thread_state64_t (21 * u64 = 168B; `rip` is qword #16 at offset 16 + 16*8 = 144!)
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

/// Maps all loadable `LC_SEGMENT_64` segments of a parsed `Mach-O` image into `vm` (skipping `__PAGEZERO`),
/// applying `pie_slide` when `MH_PIE` is set (or `filetype == MH_DYLINKER`).
pub fn map_macho64_into_vm(
    bytes: &[u8],
    parsed: &ParsedMachO64,
    vm: &mut TaskVmSpace,
    pie_slide: u64,
) -> BsdResult<LoadedMachImage> {
    if (pie_slide & 0xFFF) != 0 {
        return Err(Errno::Einval);
    }
    let slide = if (parsed.flags & MH_PIE) != 0 || parsed.filetype == MH_DYLINKER {
        pie_slide
    } else {
        0
    };

    let mut mh_header_vaddr = None;

    for seg in &parsed.segments {
        if seg.segname == "__PAGEZERO" || seg.initprot == 0 {
            continue;
        }
        if seg.vmsize == 0 {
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
        // Exact XNU `mach_loader.c:2822` behavior: when `LC_LOAD_DYLINKER` is present,
        // the kernel launches `dyld`'s `LC_UNIXTHREAD` and `dyld` resolves `LC_MAIN` in Ring 3!
        None
    };

    Ok(LoadedMachImage {
        mh_header_vaddr: header_va,
        slide,
        direct_entry_rip,
        dylinker_path: parsed.dylinker_path.clone(),
    })
}

// --- Spec-Compliant 64-bit Mach-O Binary Builder (`MH_EXECUTE` & `MH_DYLINKER`) ---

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
    out.extend_from_slice(&0u32.to_le_bytes()); // nsects
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

/// Synthesizes a complete 64-bit `MH_DYLINKER` (`0xFEEDFACF`) `/usr/lib/dyld` image
/// with `__TEXT` (`4KiB` at `base_va`, code placed at `+0x200`), `__DATA` (`4KiB` at `base_va + 0x1000`),
/// and `LC_UNIXTHREAD` pointing to `base_va + 0x200`.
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

    // `LC_UNIXTHREAD`: 16-byte header + 168-byte `x86_thread_state64_t` = 184 bytes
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
    image[8..12].copy_from_slice(&3u32.to_le_bytes()); // CPU_SUBTYPE_X86_64_ALL
    image[12..16].copy_from_slice(&MH_DYLINKER.to_le_bytes());
    image[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&0u32.to_le_bytes());
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    assert!(32 + cmds.len() <= 0x200);
    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}

/// Synthesizes a complete 64-bit PIE `MH_EXECUTE` (`0xFEEDFACF`) executable image
/// with `__PAGEZERO`, `__TEXT` (code at `+0x200`), `__DATA` (`filesize = 0x1000`, `vmsize = 0x2000` -> 4KiB `.bss`),
/// `LC_LOAD_DYLINKER`, `LC_UUID`, and `LC_MAIN` (`entryoff = 0x200`).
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
        0x2000, // 4KiB initialized + 4KiB zero-filled `.bss`!
        0x1000,
        0x1000,
        3,
        3,
    );

    // `LC_LOAD_DYLINKER` (8-byte aligned)
    let dl_bytes = dylinker.as_bytes();
    let dl_cmdsize = (12 + dl_bytes.len() + 1 + 7) & !7;
    let mut dl_cmd = vec![0u8; dl_cmdsize];
    dl_cmd[0..4].copy_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    dl_cmd[4..8].copy_from_slice(&(dl_cmdsize as u32).to_le_bytes());
    dl_cmd[8..12].copy_from_slice(&12u32.to_le_bytes());
    dl_cmd[12..12 + dl_bytes.len()].copy_from_slice(dl_bytes);
    cmds.extend_from_slice(&dl_cmd);

    // `LC_UUID` (24 bytes)
    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&uuid);

    // `LC_MAIN` (24 bytes: entryoff = 0x200, stacksize = 64 KiB)
    cmds.extend_from_slice(&LC_MAIN.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x200u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());

    let mut image = vec![0u8; 0x2000];
    image[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    image[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    image[8..12].copy_from_slice(&3u32.to_le_bytes());
    image[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    image[16..20].copy_from_slice(&6u32.to_le_bytes()); // ncmds = 6
    image[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    image[24..28].copy_from_slice(&MH_PIE.to_le_bytes());
    assert!(32 + cmds.len() <= 0x200);
    image[32..32 + cmds.len()].copy_from_slice(&cmds);

    image[0x200..0x200 + text_code_at_0x200.len()].copy_from_slice(text_code_at_0x200);
    image[0x1000..0x1000 + data_page.len().min(0x1000)]
        .copy_from_slice(&data_page[..data_page.len().min(0x1000)]);
    image
}

#![forbid(unsafe_code)]

//! Stage M46 (`v8.1.0`) — 100% `#![forbid(unsafe_code)]` Mach-O & Universal Fat (`0xCAFEBABE`)
//! Code Signature Space Allocator & Deallocator (`codesign_allocate`), matching Apple
//! `Security/OSX/libsecurity_codesigning/lib/codesign_alloc.cpp` & `cctools/misc/codesign_allocate.c`:
//! - 16-byte `LC_CODE_SIGNATURE` (`0x1D`) superblob alignment inside trailing `__LINKEDIT`
//! - `0x4000` (16 KiB) `__LINKEDIT` `vmsize` rounding for `x86_64` & `arm64` page compatibility
//! - 16 KiB (`1 << 14`) per-slice alignment inside Universal Fat (`0xCAFEBABE`) binaries
//! - Complete CLI parser (`-i <in> [-a <arch> <size> | -A <cputype> <cpusubtype> <size> | -r] [-p] -o <out>`).

#[path = "codesign_alloc_p65.rs"]
mod codesign_alloc_p65;
pub use self::codesign_alloc_p65::*;

use crate::codesign_consts::CODESIGN_ALLOC_LINKEDIT_VM_ALIGN;
use crate::codesign_consts::CODESIGN_ALLOC_SUPERBLOB_ALIGN;
use crate::codesign_consts::CPU_SUBTYPE_ARM64E;
use crate::codesign_consts::CPU_SUBTYPE_ARM64_ALL;
use crate::codesign_consts::CPU_SUBTYPE_X86_64_ALL;
use crate::codesign_consts::CPU_SUBTYPE_X86_64_H;
use crate::codesign_consts::CPU_TYPE_ARM64_CS;
use crate::codesign_consts::CPU_TYPE_I386;
use crate::codesign_consts::CPU_TYPE_X86_64_CS;
use crate::codesign_consts::LC_CODE_SIGNATURE;
use crate::errno::BsdResult;
use crate::errno::Errno;
use crate::macho::LC_SEGMENT_64;
use crate::macho::MH_MAGIC_64;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodesignArchAllocSpec {
    pub cputype: u32,
    pub cpusubtype: Option<u32>,
    pub alloc_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodesignAllocateArgs {
    pub input_path: String,
    pub output_path: String,
    pub remove_signature: bool,
    pub pad_page_align: bool,
    pub arch_specs: Vec<CodesignArchAllocSpec>,
}

/// Resolves an Apple architecture name (`x86_64`, `x86_64h`, `arm64`, `arm64e`, `i386`) to `(cputype, Option<cpusubtype>)`.
pub fn parse_arch_name(name: &str) -> Option<(u32, Option<u32>)> {
    match name {
        "x86_64" => Some((CPU_TYPE_X86_64_CS, Some(CPU_SUBTYPE_X86_64_ALL))),
        "x86_64h" => Some((CPU_TYPE_X86_64_CS, Some(CPU_SUBTYPE_X86_64_H))),
        "arm64" => Some((CPU_TYPE_ARM64_CS, Some(CPU_SUBTYPE_ARM64_ALL))),
        "arm64e" => Some((CPU_TYPE_ARM64_CS, Some(CPU_SUBTYPE_ARM64E))),
        "i386" => Some((CPU_TYPE_I386, None)),
        _ => None,
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Parses standard `/usr/bin/codesign_allocate` CLI flags (`argv[1..]`).
pub fn parse_codesign_allocate_cli(argv: &[&str]) -> BsdResult<CodesignAllocateArgs> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut remove_signature = false;
    let mut pad_page_align = false;
    let mut arch_specs = Vec::new();

    let mut i = if argv.first().is_some_and(|a| !a.starts_with('-')) {
        1usize
    } else {
        0usize
    };
    while i < argv.len() {
        match argv[i] {
            "-i" => {
                let p = *argv.get(i + 1).ok_or(Errno::Einval)?;
                input_path = Some(String::from(p));
                i += 2;
            }
            "-o" => {
                let p = *argv.get(i + 1).ok_or(Errno::Einval)?;
                output_path = Some(String::from(p));
                i += 2;
            }
            "-r" => {
                remove_signature = true;
                i += 1;
            }
            "-p" => {
                pad_page_align = true;
                i += 1;
            }
            "-a" => {
                let arch_s = *argv.get(i + 1).ok_or(Errno::Einval)?;
                let sz_s = *argv.get(i + 2).ok_or(Errno::Einval)?;
                let (cputype, cpusubtype) = parse_arch_name(arch_s).ok_or(Errno::Einval)?;
                let sz = parse_u32_auto(sz_s).ok_or(Errno::Einval)? as usize;
                if (sz % CODESIGN_ALLOC_SUPERBLOB_ALIGN) != 0 {
                    return Err(Errno::Einval);
                }
                arch_specs.push(CodesignArchAllocSpec {
                    cputype,
                    cpusubtype,
                    alloc_size: sz,
                });
                i += 3;
            }
            "-A" => {
                let ct_s = *argv.get(i + 1).ok_or(Errno::Einval)?;
                let cs_s = *argv.get(i + 2).ok_or(Errno::Einval)?;
                let sz_s = *argv.get(i + 3).ok_or(Errno::Einval)?;
                let cputype = parse_u32_auto(ct_s).ok_or(Errno::Einval)?;
                let cpusubtype = parse_u32_auto(cs_s).ok_or(Errno::Einval)?;
                let sz = parse_u32_auto(sz_s).ok_or(Errno::Einval)? as usize;
                if (sz % CODESIGN_ALLOC_SUPERBLOB_ALIGN) != 0 {
                    return Err(Errno::Einval);
                }
                arch_specs.push(CodesignArchAllocSpec {
                    cputype,
                    cpusubtype: Some(cpusubtype),
                    alloc_size: sz,
                });
                i += 4;
            }
            _ => return Err(Errno::Einval),
        }
    }

    let input_path = input_path.ok_or(Errno::Einval)?;
    let output_path = output_path.ok_or(Errno::Einval)?;
    if !remove_signature && arch_specs.is_empty() {
        return Err(Errno::Einval);
    }
    Ok(CodesignAllocateArgs {
        input_path,
        output_path,
        remove_signature,
        pad_page_align: pad_page_align,
        arch_specs,
    })
}

#[inline]
const fn align_up_usize(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

#[inline]
const fn align_up_u64(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

struct Macho64LinkeditScan {
    cputype: u32,
    cpusubtype: u32,
    ncmds: u32,
    sizeofcmds: usize,
    first_sect_off: usize,
    linkedit_cmd_off: usize,
    linkedit_fileoff: u64,
    linkedit_filesize: u64,
    cs_cmd_off: Option<usize>,
    cs_dataoff: Option<usize>,
}

fn scan_macho64_linkedit(img: &[u8]) -> BsdResult<Macho64LinkeditScan> {
    if img.len() < 32 {
        return Err(Errno::Ebadexec);
    }
    let magic = u32::from_le_bytes(img[0..4].try_into().unwrap());
    if magic != MH_MAGIC_64 {
        return Err(Errno::Ebadexec);
    }
    let cputype = u32::from_le_bytes(img[4..8].try_into().unwrap());
    let cpusubtype = u32::from_le_bytes(img[8..12].try_into().unwrap()) & 0x00FF_FFFF;
    let ncmds = u32::from_le_bytes(img[16..20].try_into().unwrap());
    let sizeofcmds = u32::from_le_bytes(img[20..24].try_into().unwrap()) as usize;
    let cmds_end = 32usize.checked_add(sizeofcmds).ok_or(Errno::Ebadexec)?;
    if cmds_end > img.len() || ncmds > 512 {
        return Err(Errno::Ebadexec);
    }

    let mut first_sect_off = img.len();
    let mut linkedit_cmd_off: Option<usize> = None;
    let mut linkedit_fileoff = 0u64;
    let mut linkedit_filesize = 0u64;
    let mut max_other_seg_end = 0u64;
    let mut cs_cmd_off: Option<usize> = None;
    let mut cs_dataoff: Option<usize> = None;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > cmds_end {
            return Err(Errno::Ebadexec);
        }
        let cmd = u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
        let cmdsz = u32::from_le_bytes(img[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsz < 8 || off + cmdsz > cmds_end {
            return Err(Errno::Ebadexec);
        }
        if cmd == LC_SEGMENT_64 && cmdsz >= 72 {
            let segname = &img[off + 8..off + 24];
            let f_off = u64::from_le_bytes(img[off + 40..off + 48].try_into().unwrap());
            let f_sz = u64::from_le_bytes(img[off + 48..off + 56].try_into().unwrap());
            let nsects = u32::from_le_bytes(img[off + 64..off + 68].try_into().unwrap()) as usize;
            if segname.starts_with(b"__LINKEDIT\0") {
                linkedit_cmd_off = Some(off);
                linkedit_fileoff = f_off;
                linkedit_filesize = f_sz;
            } else if f_sz > 0 {
                max_other_seg_end = max_other_seg_end.max(f_off.saturating_add(f_sz));
            }
            for s_idx in 0..nsects {
                let s_pos = off + 72 + s_idx * 80;
                if s_pos + 80 <= off + cmdsz {
                    let sect_foff =
                        u32::from_le_bytes(img[s_pos + 48..s_pos + 52].try_into().unwrap())
                            as usize;
                    let sect_sz =
                        u64::from_le_bytes(img[s_pos + 40..s_pos + 48].try_into().unwrap());
                    if sect_sz > 0 && sect_foff > cmds_end && sect_foff < first_sect_off {
                        first_sect_off = sect_foff;
                    }
                }
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsz == 16 {
            cs_cmd_off = Some(off);
            cs_dataoff =
                Some(u32::from_le_bytes(img[off + 8..off + 12].try_into().unwrap()) as usize);
        } else if cmd == 0x8000_0028 && cmdsz >= 24 {
            // `LC_MAIN.entryoff` bounds load-command header pad when `__TEXT` has 0 section headers
            let entryoff = u64::from_le_bytes(img[off + 8..off + 16].try_into().unwrap()) as usize;
            if entryoff > cmds_end && entryoff < first_sect_off {
                first_sect_off = entryoff;
            }
        }
        off += cmdsz;
    }

    let le_cmd_off = linkedit_cmd_off.ok_or(Errno::Ebadexec)?;
    if linkedit_fileoff < max_other_seg_end {
        return Err(Errno::Ebadexec);
    }

    Ok(Macho64LinkeditScan {
        cputype,
        cpusubtype,
        ncmds,
        sizeofcmds,
        first_sect_off,
        linkedit_cmd_off: le_cmd_off,
        linkedit_fileoff,
        linkedit_filesize,
        cs_cmd_off,
        cs_dataoff,
    })
}

/// Allocates or resizes `LC_CODE_SIGNATURE` space of `alloc_size` bytes at the end of `__LINKEDIT`
/// inside a 64-bit Mach-O slice (`Security/.../codesign_alloc.cpp` `assure_signature_space`).
pub fn assure_macho64_signature_space(slice_bytes: &[u8], alloc_size: usize) -> BsdResult<Vec<u8>> {
    let aligned_alloc = align_up_usize(alloc_size, CODESIGN_ALLOC_SUPERBLOB_ALIGN);
    let scan = scan_macho64_linkedit(slice_bytes)?;
    let mut out = slice_bytes.to_vec();

    let (cs_cmd_pos, sig_dataoff) = if let (Some(c_off), Some(d_off)) = (scan.cs_cmd_off, scan.cs_dataoff) {
        let base_off = if d_off > 0 && d_off <= out.len() {
            align_up_usize(d_off, CODESIGN_ALLOC_SUPERBLOB_ALIGN)
        } else {
            align_up_usize(out.len(), CODESIGN_ALLOC_SUPERBLOB_ALIGN)
        };
        (c_off, base_off)
    } else {
        let new_cmd_off = 32 + scan.sizeofcmds;
        if new_cmd_off + 16 > scan.first_sect_off {
            return Err(Errno::Enospc);
        }
        let le_end = (scan.linkedit_fileoff.saturating_add(scan.linkedit_filesize) as usize)
            .min(out.len());
        let base_off = align_up_usize(le_end, CODESIGN_ALLOC_SUPERBLOB_ALIGN);
        let new_ncmds = scan.ncmds + 1;
        let new_sizeofcmds = (scan.sizeofcmds + 16) as u32;
        out[16..20].copy_from_slice(&new_ncmds.to_le_bytes());
        out[20..24].copy_from_slice(&new_sizeofcmds.to_le_bytes());
        out[new_cmd_off..new_cmd_off + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        out[new_cmd_off + 4..new_cmd_off + 8].copy_from_slice(&16u32.to_le_bytes());
        (new_cmd_off, base_off)
    };

    out.truncate(sig_dataoff.min(out.len()));
    let new_file_end = sig_dataoff.checked_add(aligned_alloc).ok_or(Errno::Einval)?;
    out.resize(new_file_end, 0);

    out[cs_cmd_pos + 8..cs_cmd_pos + 12].copy_from_slice(&(sig_dataoff as u32).to_le_bytes());
    out[cs_cmd_pos + 12..cs_cmd_pos + 16].copy_from_slice(&(aligned_alloc as u32).to_le_bytes());

    let new_le_filesz = (new_file_end as u64).saturating_sub(scan.linkedit_fileoff);
    let new_le_vmsz = align_up_u64(new_le_filesz.max(1), CODESIGN_ALLOC_LINKEDIT_VM_ALIGN);
    let le_off = scan.linkedit_cmd_off;
    out[le_off + 32..le_off + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
    out[le_off + 48..le_off + 56].copy_from_slice(&new_le_filesz.to_le_bytes());

    Ok(out)
}

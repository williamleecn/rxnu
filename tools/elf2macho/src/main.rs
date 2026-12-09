#![forbid(unsafe_code)]

//! `elf2macho` — 100% `#![forbid(unsafe_code)]` Darwin `x86_64` `Mach-O` (`0xFEEDFACF`) linker/converter
//! and APFS+GPT disk image packager for RXNU Stage M9..M26:
//! - `--mode dylib`: Converts a `rustc` + `ld.lld` PIC ELF64 library into a native `MH_DYLIB` image
//!   carrying `LC_ID_DYLIB`, `LC_SEGMENT_64` (`__TEXT`, `__DATA`, `__LINKEDIT`), and a ULEB128
//!   Radix-Trie `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) exporting all global `_`-prefixed symbols.
//! - `--mode pie-exe`: Converts a `rustc` + `ld.lld` PIC ELF64 executable (`base = 0x1_0000_0000`)
//!   into a native `MH_EXECUTE | MH_PIE` image carrying `LC_LOAD_DYLINKER` (`/usr/lib/dyld`),
//!   `LC_LOAD_DYLIB` (`/usr/lib/libSystem.B.dylib`), `LC_MAIN`, and `LC_DYLD_CHAINED_FIXUPS`
//!   (`0x80000034`, `DYLD_CHAINED_PTR_64 = 2`) chaining both `__imp_<sym>` Binds and `__rebase_<sym>` Rebases!
//! - `--mode pack-gpt-apfs`: Packs compiled Mach-O files into a CRC32-verified UEFI GPT + 2-level
//!   Fletcher-64 APFS disk image for live QEMU Q35 SATA AHCI DMA mounting.
//! - `--mode pack-macos-rootfs --dir <extracted_rootfs> --out <disk.img>`: Packs an extracted macOS
//!   Base System directory tree (preserving all regular files, permissions, directories, and symbolic links)
//!   into a `512 MiB` CRC32-verified UEFI GPT + multi-leaf Fletcher-64 APFS rootfs disk image.

use rxnu_apfs::ApfsImageBuilder;
use rxnu_bsd::macho::{
    encode_exports_trie, CPU_TYPE_X86_64, DYLD_CHAINED_IMPORT, DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_START_NONE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_ID_DYLIB,
    LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT_64, LC_UUID, MH_DYLIB, MH_EXECUTE,
    MH_MAGIC_64, MH_PIE,
};
use rxnu_storage::build_gpt_disk_with_apfs_partition;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process;

const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const R_X86_64_RELATIVE: u32 = 8;
const STB_GLOBAL: u8 = 1;
const STT_FUNC: u8 = 2;

const EXE_BASE_VA: u64 = 0x0000_0001_0000_0000;
const PAGE_SIZE: usize = 4096;
const MACOS_ROOTFS_DISK_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB GPT+APFS disk

#[derive(Debug, Clone)]
struct ElfLoadSeg {
    vaddr: u64,
    memsz: u64,
    data: Vec<u8>,
    flags: u32, // PF_X=1, PF_W=2, PF_R=4
}

#[derive(Debug, Clone)]
struct ElfSym {
    name: String,
    value: u64,
    info: u8,
    shndx: u16,
}

#[derive(Debug)]
struct ParsedElf64 {
    loads: Vec<ElfLoadSeg>,
    syms: Vec<ElfSym>,
    relatives: Vec<(u64, u64)>,
}

fn u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b.get(off..off + 2).ok_or("ELF truncated u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b.get(off..off + 4).ok_or("ELF truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b.get(off..off + 8).ok_or("ELF truncated u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

fn parse_elf64(bytes: &[u8]) -> Result<ParsedElf64, String> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7FELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Err(String::from("Not a valid 64-bit little-endian ELF"));
    }
    let phoff = u64_le(bytes, 32)? as usize;
    let shoff = u64_le(bytes, 40)? as usize;
    let phentsize = u16_le(bytes, 54)? as usize;
    let phnum = u16_le(bytes, 56)? as usize;
    let shentsize = u16_le(bytes, 58)? as usize;
    let shnum = u16_le(bytes, 60)? as usize;

    let mut loads = Vec::new();
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = u32_le(bytes, off + 4)?;
        let p_offset = u64_le(bytes, off + 8)? as usize;
        let p_vaddr = u64_le(bytes, off + 16)?;
        let p_filesz = u64_le(bytes, off + 32)? as usize;
        let p_memsz = u64_le(bytes, off + 40)?;
        let slice = bytes
            .get(p_offset..p_offset + p_filesz)
            .ok_or("PT_LOAD out of bounds")?;
        loads.push(ElfLoadSeg {
            vaddr: p_vaddr,
            memsz: p_memsz,
            data: slice.to_vec(),
            flags: p_flags,
        });
    }
    loads.sort_by_key(|s| s.vaddr);

    let mut syms = Vec::new();
    let mut relatives = Vec::new();
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        let sh_type = u32_le(bytes, off + 4)?;
        if sh_type == SHT_RELA {
            let sh_offset = u64_le(bytes, off + 24)? as usize;
            let sh_size = u64_le(bytes, off + 32)? as usize;
            let sh_entsize = u64_le(bytes, off + 56)? as usize;
            if sh_entsize >= 24 {
                let count = sh_size / sh_entsize;
                for r_idx in 0..count {
                    let roff = sh_offset + r_idx * sh_entsize;
                    let r_offset = u64_le(bytes, roff)?;
                    let r_info = u64_le(bytes, roff + 8)?;
                    let r_addend = u64_le(bytes, roff + 16)?;
                    if (r_info as u32) == R_X86_64_RELATIVE {
                        relatives.push((r_offset, r_addend));
                    }
                }
            }
            continue;
        }
        if sh_type != SHT_SYMTAB {
            continue;
        }
        let sh_offset = u64_le(bytes, off + 24)? as usize;
        let sh_size = u64_le(bytes, off + 32)? as usize;
        let sh_link = u32_le(bytes, off + 40)? as usize;
        let sh_entsize = u64_le(bytes, off + 56)? as usize;
        if sh_entsize < 24 || sh_link >= shnum {
            continue;
        }

        let str_sh = shoff + sh_link * shentsize;
        let str_off = u64_le(bytes, str_sh + 24)? as usize;
        let str_sz = u64_le(bytes, str_sh + 32)? as usize;
        let strtab = bytes
            .get(str_off..str_off + str_sz)
            .ok_or("strtab out of bounds")?;

        let count = sh_size / sh_entsize;
        for s_idx in 0..count {
            let soff = sh_offset + s_idx * sh_entsize;
            let st_name = u32_le(bytes, soff)? as usize;
            let st_info = bytes[soff + 4];
            let st_shndx = u16_le(bytes, soff + 6)?;
            let st_value = u64_le(bytes, soff + 8)?;
            if st_name >= strtab.len() {
                continue;
            }
            let rem = &strtab[st_name..];
            let nul = rem.iter().position(|&c| c == 0).unwrap_or(rem.len());
            let name = std::str::from_utf8(&rem[..nul]).unwrap_or("").to_string();
            if !name.is_empty() {
                syms.push(ElfSym {
                    name,
                    value: st_value,
                    info: st_info,
                    shndx: st_shndx,
                });
            }
        }
    }

    Ok(ParsedElf64 { loads, syms, relatives })
}

#[allow(clippy::too_many_arguments)]
fn emit_seg64_cmd(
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

fn emit_dylib_cmd(out: &mut Vec<u8>, cmd: u32, path: &str) {
    let pb = path.as_bytes();
    let cmdsize = align_up(24 + pb.len() + 1, 8);
    let mut buf = vec![0u8; cmdsize];
    buf[0..4].copy_from_slice(&cmd.to_le_bytes());
    buf[4..8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&24u32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&0x051E_0000u32.to_le_bytes());
    buf[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    buf[24..24 + pb.len()].copy_from_slice(pb);
    out.extend_from_slice(&buf);
}

fn emit_dylinker_cmd(out: &mut Vec<u8>, path: &str) {
    let pb = path.as_bytes();
    let cmdsize = align_up(12 + pb.len() + 1, 8);
    let mut buf = vec![0u8; cmdsize];
    buf[0..4].copy_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    buf[4..8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&12u32.to_le_bytes());
    buf[12..12 + pb.len()].copy_from_slice(pb);
    out.extend_from_slice(&buf);
}

fn emit_linkedit_data_cmd(out: &mut Vec<u8>, cmd: u32, dataoff: u32, datasize: u32) {
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&dataoff.to_le_bytes());
    out.extend_from_slice(&datasize.to_le_bytes());
}

fn convert_to_mh_dylib(elf: &ParsedElf64, install_name: &str) -> Result<Vec<u8>, String> {
    let text_load = elf
        .loads
        .iter()
        .find(|s| (s.flags & 1) != 0)
        .ok_or("Missing executable PT_LOAD in dylib ELF")?;
    if text_load.vaddr < 0x400 {
        return Err(format!(
            "dylib .text vaddr 0x{:x} must be >= 0x400",
            text_load.vaddr
        ));
    }

    let text_end = (text_load.vaddr as usize) + text_load.data.len();
    let text_vmsize = align_up(text_end, PAGE_SIZE);
    let mut text_bytes = vec![0u8; text_vmsize];
    text_bytes[text_load.vaddr as usize..text_end].copy_from_slice(&text_load.data);

    let data_load_opt = elf.loads.iter().find(|s| (s.flags & 2) != 0 && (s.flags & 1) == 0);
    let (data_vmaddr, data_vmsize, data_bytes) = if let Some(dl) = data_load_opt {
        let dv = dl.vaddr as usize;
        if dv < text_vmsize || (dv & 0xFFF) != 0 {
            return Err(format!("dylib .data vaddr 0x{:x} misaligned or overlaps __TEXT", dv));
        }
        let d_msz = align_up((dl.memsz as usize).max(PAGE_SIZE), PAGE_SIZE);
        let d_fsz = align_up(dl.data.len().max(PAGE_SIZE), PAGE_SIZE);
        let mut db = vec![0u8; d_fsz];
        db[..dl.data.len()].copy_from_slice(&dl.data);
        (dv as u64, d_msz as u64, db)
    } else {
        (text_vmsize as u64, PAGE_SIZE as u64, vec![0u8; PAGE_SIZE])
    };

    let mut exports_owned: Vec<(String, u64)> = Vec::new();
    for sym in &elf.syms {
        let bind = sym.info >> 4;
        let stype = sym.info & 0xF;
        if sym.shndx != 0
            && bind == STB_GLOBAL
            && stype == STT_FUNC
            && sym.name.starts_with('_')
            && !sym.name.starts_with("_ZN")
            && !sym.name.starts_with("__")
        {
            exports_owned.push((sym.name.clone(), sym.value));
        }
    }
    exports_owned.sort_by(|a, b| a.0.cmp(&b.0));
    exports_owned.dedup_by(|a, b| a.0 == b.0);
    if exports_owned.is_empty() {
        return Err(String::from("No exported `_` functions found in dylib ELF"));
    }

    let export_refs: Vec<(&str, u64)> = exports_owned
        .iter()
        .map(|(n, off)| (n.as_str(), *off))
        .collect();
    let trie_blob = encode_exports_trie(&export_refs);
    let linkedit_fileoff = text_bytes.len() + data_bytes.len();
    let linkedit_vmaddr = data_vmaddr + data_vmsize;
    let linkedit_filesz = align_up(trie_blob.len().max(64), PAGE_SIZE);
    let mut linkedit_bytes = vec![0u8; linkedit_filesz];
    linkedit_bytes[..trie_blob.len()].copy_from_slice(&trie_blob);

    let mut cmds = Vec::new();
    let mut ncmds = 0u32;

    emit_seg64_cmd(
        &mut cmds,
        "__TEXT",
        0,
        text_vmsize as u64,
        0,
        text_bytes.len() as u64,
        5,
        5,
    );
    ncmds += 1;

    emit_seg64_cmd(
        &mut cmds,
        "__DATA",
        data_vmaddr,
        data_vmsize,
        text_bytes.len() as u64,
        data_bytes.len() as u64,
        3,
        3,
    );
    ncmds += 1;

    emit_seg64_cmd(
        &mut cmds,
        "__LINKEDIT",
        linkedit_vmaddr,
        linkedit_filesz as u64,
        linkedit_fileoff as u64,
        linkedit_filesz as u64,
        1,
        1,
    );
    ncmds += 1;

    emit_dylib_cmd(&mut cmds, LC_ID_DYLIB, install_name);
    ncmds += 1;

    emit_linkedit_data_cmd(
        &mut cmds,
        LC_DYLD_EXPORTS_TRIE,
        linkedit_fileoff as u32,
        trie_blob.len() as u32,
    );
    ncmds += 1;

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNU_LIBSYSTEM09");
    ncmds += 1;

    if 32 + cmds.len() > 0x400 {
        return Err(String::from("MH_DYLIB load commands exceed 0x400 header pad"));
    }

    text_bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    text_bytes[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    text_bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
    text_bytes[12..16].copy_from_slice(&MH_DYLIB.to_le_bytes());
    text_bytes[16..20].copy_from_slice(&ncmds.to_le_bytes());
    text_bytes[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    text_bytes[24..28].copy_from_slice(&0u32.to_le_bytes());
    text_bytes[32..32 + cmds.len()].copy_from_slice(&cmds);

    let mut out = Vec::with_capacity(text_bytes.len() + data_bytes.len() + linkedit_bytes.len());
    out.extend_from_slice(&text_bytes);
    out.extend_from_slice(&data_bytes);
    out.extend_from_slice(&linkedit_bytes);
    println!(
        "  [elf2macho] Built MH_DYLIB '{}' ({} bytes, {} exports in LC_DYLD_EXPORTS_TRIE)",
        install_name,
        out.len(),
        exports_owned.len()
    );
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
enum ChainedSlot {
    Bind { import_ord: u32 },
    Rebase { target_vmaddr: u64 },
}

fn convert_to_pie_exe(
    elf: &ParsedElf64,
    entry_sym: &str,
    dylib_path: &str,
) -> Result<Vec<u8>, String> {
    let text_load = elf
        .loads
        .iter()
        .find(|s| (s.flags & 1) != 0)
        .ok_or("Missing executable PT_LOAD in PIE ELF")?;
    if text_load.vaddr < EXE_BASE_VA + 0x400 {
        return Err(format!(
            "PIE .text vaddr 0x{:x} must be >= 0x{:x}",
            text_load.vaddr,
            EXE_BASE_VA + 0x400
        ));
    }

    let text_rel_off = (text_load.vaddr - EXE_BASE_VA) as usize;
    let text_end = text_rel_off + text_load.data.len();
    let text_vmsize = align_up(text_end, PAGE_SIZE);
    let mut text_bytes = vec![0u8; text_vmsize];
    text_bytes[text_rel_off..text_end].copy_from_slice(&text_load.data);

    let data_load = elf
        .loads
        .iter()
        .find(|s| (s.flags & 2) != 0 && (s.flags & 1) == 0)
        .ok_or("Missing writable .data PT_LOAD in PIE ELF")?;
    let data_vmaddr = data_load.vaddr;
    if data_vmaddr < EXE_BASE_VA + (text_vmsize as u64) || (data_vmaddr & 0xFFF) != 0 {
        return Err(format!(
            "PIE .data vaddr 0x{:x} overlaps __TEXT or not 4K-aligned",
            data_vmaddr
        ));
    }
    let data_vmsize = align_up((data_load.memsz as usize).max(PAGE_SIZE), PAGE_SIZE);
    let data_filesz = align_up(data_load.data.len().max(PAGE_SIZE), PAGE_SIZE);
    let mut data_bytes = vec![0u8; data_filesz];
    data_bytes[..data_load.data.len()].copy_from_slice(&data_load.data);

    let sym_map: BTreeMap<&str, u64> = elf
        .syms
        .iter()
        .filter(|s| s.shndx != 0)
        .map(|s| (s.name.as_str(), s.value))
        .collect();

    let main_va = *sym_map
        .get(entry_sym)
        .ok_or_else(|| format!("Entry symbol '{}' not found in ELF", entry_sym))?;
    let entry_off = main_va
        .checked_sub(EXE_BASE_VA)
        .ok_or("Entry symbol below EXE_BASE_VA")?;

    let mut imports_list: Vec<String> = Vec::new();
    let mut slots_by_off: BTreeMap<usize, ChainedSlot> = BTreeMap::new();

    for &(r_offset, r_addend) in &elf.relatives {
        if r_offset >= data_vmaddr && r_offset + 8 <= data_vmaddr + (data_bytes.len() as u64) {
            let off_in_data = (r_offset - data_vmaddr) as usize;
            if (off_in_data & 7) != 0 {
                return Err(format!("Misaligned R_X86_64_RELATIVE at 0x{:x}", r_offset));
            }
            slots_by_off.insert(
                off_in_data,
                ChainedSlot::Rebase {
                    target_vmaddr: r_addend,
                },
            );
        }
    }

    for sym in &elf.syms {
        if sym.shndx == 0 {
            continue;
        }
        if let Some(imp_target) = sym.name.strip_prefix("__imp_") {
            let off_in_data = sym
                .value
                .checked_sub(data_vmaddr)
                .ok_or("__imp_ symbol outside __DATA")? as usize;
            if (off_in_data & 7) != 0 || off_in_data + 8 > data_bytes.len() {
                return Err(format!("Misaligned or OOB __imp_ slot '{}'", sym.name));
            }
            let ord = if let Some(pos) = imports_list.iter().position(|s| s == imp_target) {
                pos as u32
            } else {
                let idx = imports_list.len() as u32;
                imports_list.push(String::from(imp_target));
                idx
            };
            slots_by_off.insert(off_in_data, ChainedSlot::Bind { import_ord: ord });
        } else if let Some(reb_target_name) = sym.name.strip_prefix("__rebase_") {
            let off_in_data = sym
                .value
                .checked_sub(data_vmaddr)
                .ok_or("__rebase_ symbol outside __DATA")? as usize;
            if (off_in_data & 7) != 0 || off_in_data + 8 > data_bytes.len() {
                return Err(format!("Misaligned or OOB __rebase_ slot '{}'", sym.name));
            }
            let target_va = *sym_map.get(reb_target_name).ok_or_else(|| {
                format!(
                    "Rebase target symbol '{}' for '{}' not found",
                    reb_target_name, sym.name
                )
            })?;
            slots_by_off.insert(
                off_in_data,
                ChainedSlot::Rebase {
                    target_vmaddr: target_va,
                },
            );
        }
    }

    let page_count = data_filesz / PAGE_SIZE;
    let mut page_starts = vec![DYLD_CHAINED_PTR_START_NONE; page_count];
    let mut total_binds = 0usize;
    let mut total_rebases = 0usize;

    for (p_idx, p_start_slot) in page_starts.iter_mut().enumerate() {
        let p_begin = p_idx * PAGE_SIZE;
        let p_end = p_begin + PAGE_SIZE;
        let page_items: Vec<(usize, ChainedSlot)> = slots_by_off
            .range(p_begin..p_end)
            .map(|(&off, &slot)| (off, slot))
            .collect();
        if page_items.is_empty() {
            continue;
        }
        *p_start_slot = (page_items[0].0 - p_begin) as u16;

        for idx in 0..page_items.len() {
            let (cur_off, slot) = page_items[idx];
            let next_u4: u64 = if idx + 1 < page_items.len() {
                ((page_items[idx + 1].0 - cur_off) / 4) as u64
            } else {
                0
            };
            let raw_qword = match slot {
                ChainedSlot::Bind { import_ord } => {
                    total_binds += 1;
                    (1u64 << 63) | ((next_u4 & 0xFFF) << 51) | ((import_ord as u64) & 0xFF_FFFF)
                }
                ChainedSlot::Rebase { target_vmaddr } => {
                    total_rebases += 1;
                    let high8 = (target_vmaddr >> 56) & 0xFF;
                    let low36 = target_vmaddr & 0x000F_FFFF_FFFF;
                    ((next_u4 & 0xFFF) << 51) | (high8 << 36) | low36
                }
            };
            data_bytes[cur_off..cur_off + 8].copy_from_slice(&raw_qword.to_le_bytes());
        }
    }

    let mut cf = vec![0u8; 28];
    let starts_offset = cf.len();
    let seg_info_rel_data: u32 = 24;
    cf.extend_from_slice(&4u32.to_le_bytes());
    cf.extend_from_slice(&0u32.to_le_bytes());
    cf.extend_from_slice(&0u32.to_le_bytes());
    cf.extend_from_slice(&seg_info_rel_data.to_le_bytes());
    cf.extend_from_slice(&0u32.to_le_bytes());
    cf.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(cf.len() - starts_offset, seg_info_rel_data as usize);

    let seg_struct_start = cf.len();
    let seg_struct_size = align_up(22 + page_count * 2, 8);
    let data_seg_offset = data_vmaddr - EXE_BASE_VA;
    cf.extend_from_slice(&(seg_struct_size as u32).to_le_bytes());
    cf.extend_from_slice(&(PAGE_SIZE as u16).to_le_bytes());
    cf.extend_from_slice(&DYLD_CHAINED_PTR_64.to_le_bytes());
    cf.extend_from_slice(&data_seg_offset.to_le_bytes());
    cf.extend_from_slice(&0u32.to_le_bytes());
    cf.extend_from_slice(&(page_count as u16).to_le_bytes());
    for &ps in &page_starts {
        cf.extend_from_slice(&ps.to_le_bytes());
    }
    while cf.len() - seg_struct_start < seg_struct_size {
        cf.push(0);
    }

    let imports_offset = cf.len();
    let mut symbols_pool = vec![0u8];
    for imp_name in &imports_list {
        let name_off = symbols_pool.len() as u32;
        symbols_pool.extend_from_slice(imp_name.as_bytes());
        symbols_pool.push(0);
        let raw_imp: u32 = (name_off << 9) | 1u32;
        cf.extend_from_slice(&raw_imp.to_le_bytes());
    }
    let symbols_offset = cf.len();
    cf.extend_from_slice(&symbols_pool);
    while (cf.len() & 7) != 0 {
        cf.push(0);
    }

    cf[0..4].copy_from_slice(&0u32.to_le_bytes());
    cf[4..8].copy_from_slice(&(starts_offset as u32).to_le_bytes());
    cf[8..12].copy_from_slice(&(imports_offset as u32).to_le_bytes());
    cf[12..16].copy_from_slice(&(symbols_offset as u32).to_le_bytes());
    cf[16..20].copy_from_slice(&(imports_list.len() as u32).to_le_bytes());
    cf[20..24].copy_from_slice(&DYLD_CHAINED_IMPORT.to_le_bytes());
    cf[24..28].copy_from_slice(&0u32.to_le_bytes());

    let linkedit_fileoff = text_bytes.len() + data_bytes.len();
    let linkedit_vmaddr = data_vmaddr + (data_vmsize as u64);
    let linkedit_filesz = align_up(cf.len().max(64), PAGE_SIZE);
    let mut linkedit_bytes = vec![0u8; linkedit_filesz];
    linkedit_bytes[..cf.len()].copy_from_slice(&cf);

    let mut cmds = Vec::new();
    let mut ncmds = 0u32;

    emit_seg64_cmd(&mut cmds, "__PAGEZERO", 0, EXE_BASE_VA, 0, 0, 0, 0);
    ncmds += 1;
    emit_seg64_cmd(
        &mut cmds,
        "__TEXT",
        EXE_BASE_VA,
        text_vmsize as u64,
        0,
        text_bytes.len() as u64,
        5,
        5,
    );
    ncmds += 1;
    emit_seg64_cmd(
        &mut cmds,
        "__DATA",
        data_vmaddr,
        data_vmsize as u64,
        text_bytes.len() as u64,
        data_bytes.len() as u64,
        3,
        3,
    );
    ncmds += 1;
    emit_seg64_cmd(
        &mut cmds,
        "__LINKEDIT",
        linkedit_vmaddr,
        linkedit_filesz as u64,
        linkedit_fileoff as u64,
        linkedit_filesz as u64,
        1,
        1,
    );
    ncmds += 1;

    emit_dylinker_cmd(&mut cmds, "/usr/lib/dyld");
    ncmds += 1;
    emit_dylib_cmd(&mut cmds, LC_LOAD_DYLIB, dylib_path);
    ncmds += 1;
    emit_linkedit_data_cmd(
        &mut cmds,
        LC_DYLD_CHAINED_FIXUPS,
        linkedit_fileoff as u32,
        cf.len() as u32,
    );
    ncmds += 1;

    cmds.extend_from_slice(&LC_MAIN.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&entry_off.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());
    ncmds += 1;

    cmds.extend_from_slice(&LC_UUID.to_le_bytes());
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNU_PIE_EXEC_09");
    ncmds += 1;

    if 32 + cmds.len() > 0x400 {
        return Err(String::from("MH_EXECUTE load commands exceed 0x400 header pad"));
    }

    text_bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    text_bytes[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    text_bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
    text_bytes[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    text_bytes[16..20].copy_from_slice(&ncmds.to_le_bytes());
    text_bytes[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    text_bytes[24..28].copy_from_slice(&MH_PIE.to_le_bytes());
    text_bytes[32..32 + cmds.len()].copy_from_slice(&cmds);

    let mut out = Vec::with_capacity(text_bytes.len() + data_bytes.len() + linkedit_bytes.len());
    out.extend_from_slice(&text_bytes);
    out.extend_from_slice(&data_bytes);
    out.extend_from_slice(&linkedit_bytes);
    println!(
        "  [elf2macho] Built MH_EXECUTE|MH_PIE ({} bytes, entryoff=0x{:x}, binds={}, rebases={})",
        out.len(),
        entry_off,
        total_binds,
        total_rebases
    );
    Ok(out)
}

fn walk_host_rootfs_recursive(
    host_dir: &Path,
    vfs_prefix: &str,
    builder: &mut ApfsImageBuilder,
    file_cnt: &mut usize,
    symlink_cnt: &mut usize,
    dir_cnt: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let rd = fs::read_dir(host_dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", host_dir.display(), e))?;
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|e| format!("Dir entry error: {}", e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| String::from("Non-UTF8 filename in rootfs"))?;
        if name == ".DS_Store" {
            continue;
        }
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_host) in entries {
        let child_vfs = format!("{}/{}", vfs_prefix, name);
        let meta = fs::symlink_metadata(&child_host)
            .map_err(|e| format!("symlink_metadata '{}' failed: {}", child_host.display(), e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = fs::read_link(&child_host)
                .map_err(|e| format!("read_link '{}' failed: {}", child_host.display(), e))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| format!("Non-UTF8 symlink target in '{}'", child_host.display()))?;
            builder.add_symlink(&child_vfs, target_str);
            *symlink_cnt += 1;
        } else if ft.is_dir() {
            builder.add_dir(&child_vfs);
            *dir_cnt += 1;
            walk_host_rootfs_recursive(
                &child_host,
                &child_vfs,
                builder,
                file_cnt,
                symlink_cnt,
                dir_cnt,
                total_bytes,
            )?;
        } else if ft.is_file() {
            let perm = (meta.permissions().mode() & 0o7777) as u16;
            let bytes = fs::read(&child_host)
                .map_err(|e| format!("Failed to read '{}': {}", child_host.display(), e))?;
            *total_bytes += bytes.len() as u64;
            builder.add_file_with_mode(&child_vfs, perm, bytes);
            *file_cnt += 1;
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return Err(String::from(
            "Usage:\n  elf2macho --mode dylib --install-name <path> --in <in.elf> --out <out.dylib>\n  elf2macho --mode pie-exe --dylib <path> --entry <sym> --in <in.elf> --out <out.macho>\n  elf2macho --mode pack-gpt-apfs --out <disk.img> <vfs_path=host_path>...\n  elf2macho --mode pack-macos-rootfs --dir <rootfs_dir> --out <disk.img>",
        ));
    }

    let mut mode = String::new();
    let mut in_path = String::new();
    let mut out_path = String::new();
    let mut rootfs_dir = String::new();
    let mut install_name = String::from("/usr/lib/libSystem.B.dylib");
    let mut dylib_dep = String::from("/usr/lib/libSystem.B.dylib");
    let mut entry_sym = String::from("main");
    let mut pack_specs: Vec<(String, String)> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                mode = args.get(i).ok_or("Missing --mode val")?.clone();
            }
            "--in" => {
                i += 1;
                in_path = args.get(i).ok_or("Missing --in val")?.clone();
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).ok_or("Missing --out val")?.clone();
            }
            "--dir" => {
                i += 1;
                rootfs_dir = args.get(i).ok_or("Missing --dir val")?.clone();
            }
            "--install-name" => {
                i += 1;
                install_name = args.get(i).ok_or("Missing --install-name val")?.clone();
            }
            "--dylib" => {
                i += 1;
                dylib_dep = args.get(i).ok_or("Missing --dylib val")?.clone();
            }
            "--entry" => {
                i += 1;
                entry_sym = args.get(i).ok_or("Missing --entry val")?.clone();
            }
            spec if spec.contains('=') => {
                let (vp, hp) = spec.split_once('=').unwrap();
                pack_specs.push((String::from(vp), String::from(hp)));
            }
            other => return Err(format!("Unknown argument: {}", other)),
        }
        i += 1;
    }

    match mode.as_str() {
        "dylib" => {
            let raw = fs::read(&in_path).map_err(|e| format!("Failed to read {}: {}", in_path, e))?;
            let elf = parse_elf64(&raw)?;
            let macho = convert_to_mh_dylib(&elf, &install_name)?;
            fs::write(&out_path, &macho)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
        }
        "pie-exe" => {
            let raw = fs::read(&in_path).map_err(|e| format!("Failed to read {}: {}", in_path, e))?;
            let elf = parse_elf64(&raw)?;
            let macho = convert_to_pie_exe(&elf, &entry_sym, &dylib_dep)?;
            fs::write(&out_path, &macho)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
        }
        "pack-gpt-apfs" => {
            let mut builder = ApfsImageBuilder::new_multilevel("UserlandHD", 300);
            for (vfs_path, host_path) in &pack_specs {
                let bytes = fs::read(host_path)
                    .map_err(|e| format!("Failed to read {}: {}", host_path, e))?;
                builder.add_file(vfs_path, bytes);
            }
            let apfs_img = builder.build();
            let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU UserlandHD", &apfs_img, 96);
            if gpt_disk.len() < 8192 * 512 {
                gpt_disk.resize(8192 * 512, 0);
            }
            fs::write(&out_path, &gpt_disk)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
            println!(
                "  [elf2macho] Packed {} Mach-O files into GPT+APFS disk '{}' ({} KiB)",
                pack_specs.len(),
                out_path,
                gpt_disk.len() / 1024
            );
        }
        "pack-macos-rootfs" => {
            if rootfs_dir.is_empty() || out_path.is_empty() {
                return Err(String::from(
                    "pack-macos-rootfs requires --dir <rootfs_dir> and --out <disk.img>",
                ));
            }
            let root_path = Path::new(&rootfs_dir);
            if !root_path.is_dir() {
                return Err(format!("Rootfs directory '{}' does not exist", rootfs_dir));
            }
            let mut builder = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2400);
            let mut file_cnt = 0usize;
            let mut symlink_cnt = 0usize;
            let mut dir_cnt = 0usize;
            let mut total_bytes = 0u64;
            walk_host_rootfs_recursive(
                root_path,
                "",
                &mut builder,
                &mut file_cnt,
                &mut symlink_cnt,
                &mut dir_cnt,
                &mut total_bytes,
            )?;
            let apfs_img = builder.build();
            let apfs_len = apfs_img.len();
            let gpt_disk =
                build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 2048);
            drop(apfs_img);

            let mut out_file = fs::File::create(&out_path)
                .map_err(|e| format!("Failed to create {}: {}", out_path, e))?;
            out_file
                .write_all(&gpt_disk)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
            if (gpt_disk.len() as u64) < MACOS_ROOTFS_DISK_BYTES {
                out_file
                    .set_len(MACOS_ROOTFS_DISK_BYTES)
                    .map_err(|e| format!("Failed to set_len on {}: {}", out_path, e))?;
            }
            println!(
                "  [elf2macho] Packed macOS 15.2 rootfs ({} regular files, {} symlinks, {} dirs, {:.2} MiB payload -> {:.2} MiB APFS) into 512 MiB GPT+APFS disk '{}'",
                file_cnt,
                symlink_cnt,
                dir_cnt,
                (total_bytes as f64) / (1024.0 * 1024.0),
                (apfs_len as f64) / (1024.0 * 1024.0),
                out_path
            );
        }
        _ => return Err(format!("Unsupported --mode '{}'", mode)),
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("elf2macho error: {}", e);
        process::exit(1);
    }
}

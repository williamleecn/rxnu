//! ELF64 to Darwin `x86_64` `MH_DYLIB` & `MH_EXECUTE | MH_PIE` Converter
//! (`LC_DYLD_EXPORTS_TRIE` & `LC_DYLD_CHAINED_FIXUPS`).

use crate::elf64::{ParsedElf64, STB_GLOBAL, STT_FUNC};
use rxnu_bsd::macho::{
    encode_exports_trie, CPU_TYPE_X86_64, DYLD_CHAINED_IMPORT, DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_START_NONE, LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_ID_DYLIB,
    LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT_64, LC_UUID, MH_DYLIB, MH_EXECUTE,
    MH_MAGIC_64, MH_PIE,
};
use std::collections::BTreeMap;

const EXE_BASE_VA: u64 = 0x0000_0001_0000_0000;
const PAGE_SIZE: usize = 4096;

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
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

pub(crate) fn convert_to_mh_dylib(elf: &ParsedElf64, install_name: &str) -> Result<Vec<u8>, String> {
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

    let data_load_opt = elf
        .loads
        .iter()
        .find(|s| (s.flags & 2) != 0 && (s.flags & 1) == 0);
    let (data_vmaddr, data_vmsize, data_bytes) = if let Some(dl) = data_load_opt {
        let dv = dl.vaddr as usize;
        if dv < text_vmsize || (dv & 0xFFF) != 0 {
            return Err(format!(
                "dylib .data vaddr 0x{:x} misaligned or overlaps __TEXT",
                dv
            ));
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
        return Err(String::from(
            "MH_DYLIB load commands exceed 0x400 header pad",
        ));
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

pub(crate) fn convert_to_pie_exe(
    elf: &ParsedElf64,
    entry_sym: &str,
    dylib_path: Option<&str>,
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

    if let Some(dp) = dylib_path {
        emit_dylinker_cmd(&mut cmds, "/usr/lib/dyld");
        ncmds += 1;
        emit_dylib_cmd(&mut cmds, LC_LOAD_DYLIB, dp);
        ncmds += 1;
    }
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
        return Err(String::from(
            "MH_EXECUTE load commands exceed 0x400 header pad",
        ));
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

//! ELF64 to Darwin `x86_64` `MH_DYLIB` (`LC_DYLD_EXPORTS_TRIE`) Converter & Mach-O Load-Command Emitters.

use crate::elf64::{ParsedElf64, STB_GLOBAL, STT_FUNC};
use rxnu_bsd::macho::{
    encode_exports_trie, CPU_TYPE_X86_64, LC_DYLD_EXPORTS_TRIE, LC_ID_DYLIB, LC_LOAD_DYLINKER,
    LC_SEGMENT_64, LC_UUID, MH_DYLIB, MH_MAGIC_64,
};

pub(super) const PAGE_SIZE: usize = 4096;

pub(super) fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_seg64_cmd(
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

pub(super) fn emit_dylib_cmd(out: &mut Vec<u8>, cmd: u32, path: &str) {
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

pub(super) fn emit_dylinker_cmd(out: &mut Vec<u8>, path: &str) {
    let pb = path.as_bytes();
    let cmdsize = align_up(12 + pb.len() + 1, 8);
    let mut buf = vec![0u8; cmdsize];
    buf[0..4].copy_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
    buf[4..8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&12u32.to_le_bytes());
    buf[12..12 + pb.len()].copy_from_slice(pb);
    out.extend_from_slice(&buf);
}

pub(super) fn emit_linkedit_data_cmd(out: &mut Vec<u8>, cmd: u32, dataoff: u32, datasize: u32) {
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

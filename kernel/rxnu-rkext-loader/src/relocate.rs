#![forbid(unsafe_code)]

//! ELF64 `ET_REL` `.rkext` `W^X` Section Bucketing, GOT Slot Synthesis, & `SHT_RELA` Relocation Planner.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_hal::kmod::{
    materialize_kmod_image, AllowedKernelSymbol, RelocKind, SectionLoadDesc, SectionProtection,
    VerifiedRelocPatch,
};
use rxnu_hal::mm::PAGE_SIZE;

use crate::{
    extract_and_verify_metadata, parse_elf64_headers, read_cstr, read_u16_le, read_u32_le,
    read_u64_le, LoadedRkextModule, RkextLoadError, Shdr64,
};

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;

const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;

const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xFFF1;

const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GOTPCREL: u32 = 9;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
const R_X86_64_GOTPCRELX: u32 = 41;
const R_X86_64_REX_GOTPCRELX: u32 = 42;


#[derive(Clone, Copy)]
struct Sym64 {
    st_name: u32,
    st_shndx: u16,
    st_value: u64,
}


fn read_i64_le(b: &[u8], off: usize) -> Result<i64, RkextLoadError> {
    Ok(read_u64_le(b, off)? as i64)
}

/// Validates, relocates, and maps an `ET_REL` `.rkext` image into `0xFFFF_FF7F_C000_0000+` under `W^X`.
pub fn load_rkext_elf(
    elf: &[u8],
    allowlist: &[AllowedKernelSymbol],
) -> Result<LoadedRkextModule, RkextLoadError> {
    let (_, shdrs, shstrtab) = parse_elf64_headers(elf)?;
    let metadata = extract_and_verify_metadata(elf, &shdrs, shstrtab)?;

    // Group `SHF_ALLOC` sections into 3 page-separated `W^X` buckets: RX, RO (+ GOT), RW.
    let mut sec_module_offset: Vec<Option<usize>> = vec![None; shdrs.len()];

    let mut rx_buf: Vec<u8> = Vec::new();
    let mut ro_buf: Vec<u8> = Vec::new();
    let mut rw_buf: Vec<u8> = Vec::new();

    // Pass 1: pack RX sections (`SHF_ALLOC | SHF_EXECINSTR`).
    for (idx, sh) in shdrs.iter().enumerate() {
        if (sh.sh_flags & SHF_ALLOC) != 0 && (sh.sh_flags & SHF_EXECINSTR) != 0 {
            let off = append_section_aligned(elf, sh, &mut rx_buf)?;
            sec_module_offset[idx] = Some(off);
        }
    }
    let rx_pages = ((rx_buf.len().max(1)) + PAGE_SIZE - 1) / PAGE_SIZE;
    let ro_base_byte = rx_pages * PAGE_SIZE;

    // Pass 2: pack RO sections (`SHF_ALLOC` and neither `WRITE` nor `EXEC`).
    for (idx, sh) in shdrs.iter().enumerate() {
        if (sh.sh_flags & SHF_ALLOC) != 0
            && (sh.sh_flags & SHF_EXECINSTR) == 0
            && (sh.sh_flags & SHF_WRITE) == 0
        {
            let rel = append_section_aligned(elf, sh, &mut ro_buf)?;
            sec_module_offset[idx] = Some(ro_base_byte + rel);
        }
    }
    // Pre-scan `SHT_RELA` sections targeting `SHF_ALLOC` sections to count required GOT slots dynamically!
    let mut needed_got_syms: Vec<usize> = Vec::new();
    for rela_sh in shdrs.iter().filter(|s| s.sh_type == SHT_RELA) {
        let target_idx = rela_sh.sh_info as usize;
        let is_alloc = shdrs.get(target_idx).is_some_and(|ts| (ts.sh_flags & SHF_ALLOC) != 0);
        if !is_alloc || rela_sh.sh_entsize < 24 {
            continue;
        }
        let rela_bytes = elf
            .get(rela_sh.sh_offset..rela_sh.sh_offset.saturating_add(rela_sh.sh_size))
            .ok_or(RkextLoadError::TruncatedElf)?;
        let count = rela_sh.sh_size / rela_sh.sh_entsize;
        for r_i in 0..count {
            let r_info = read_u64_le(rela_bytes, r_i * rela_sh.sh_entsize + 8)?;
            let r_type = (r_info & 0xFFFF_FFFF) as u32;
            if matches!(r_type, R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX) {
                let sym_idx = (r_info >> 32) as usize;
                if !needed_got_syms.contains(&sym_idx) {
                    needed_got_syms.push(sym_idx);
                }
            }
        }
    }

    while (ro_buf.len() & 7) != 0 {
        ro_buf.push(0);
    }
    let got_start_in_ro = ro_buf.len();
    let max_got_slots = needed_got_syms.len();
    let got_end = max_got_slots.checked_mul(8).and_then(|b| got_start_in_ro.checked_add(b)).ok_or(RkextLoadError::OutOfBoundsOffset)?;
    if got_end > 64 * 1024 * 1024 {
        return Err(RkextLoadError::OutOfBoundsOffset);
    }
    ro_buf.resize(got_end, 0);

    let ro_pages = (ro_buf.len() + PAGE_SIZE - 1) / PAGE_SIZE;
    let rw_base_byte = (rx_pages + ro_pages) * PAGE_SIZE;

    // Pass 3: pack RW sections (`SHF_ALLOC | SHF_WRITE`, including `.data`, `.data.rel.ro`, `.bss`).
    for (idx, sh) in shdrs.iter().enumerate() {
        if (sh.sh_flags & SHF_ALLOC) != 0
            && (sh.sh_flags & SHF_EXECINSTR) == 0
            && (sh.sh_flags & SHF_WRITE) != 0
        {
            let rel = append_section_aligned(elf, sh, &mut rw_buf)?;
            sec_module_offset[idx] = Some(rw_base_byte + rel);
        }
    }
    let rw_pages = if rw_buf.is_empty() {
        0
    } else {
        (rw_buf.len() + PAGE_SIZE - 1) / PAGE_SIZE
    };
    let total_pages = rx_pages.checked_add(ro_pages).and_then(|p| p.checked_add(rw_pages)).ok_or(RkextLoadError::OutOfBoundsOffset)?;

    // Locate `.symtab` and its linked `.strtab`.
    let symtab_sh = shdrs
        .iter()
        .find(|s| s.sh_type == SHT_SYMTAB)
        .ok_or(RkextLoadError::MissingSymtab)?;
    if symtab_sh.sh_entsize < 24 {
        return Err(RkextLoadError::InvalidElfHeader);
    }
    let sym_str_sh = shdrs
        .get(symtab_sh.sh_link as usize)
        .ok_or(RkextLoadError::MissingSymtab)?;
    let sym_strtab = elf
        .get(sym_str_sh.sh_offset..sym_str_sh.sh_offset.saturating_add(sym_str_sh.sh_size))
        .ok_or(RkextLoadError::TruncatedElf)?;
    let sym_bytes = elf
        .get(symtab_sh.sh_offset..symtab_sh.sh_offset.saturating_add(symtab_sh.sh_size))
        .ok_or(RkextLoadError::TruncatedElf)?;

    let sym_count = symtab_sh.sh_size / symtab_sh.sh_entsize;
    let mut syms = Vec::with_capacity(sym_count);
    let mut entry_offset_opt: Option<usize> = None;

    for i in 0..sym_count {
        let b = i * symtab_sh.sh_entsize;
        let sym = Sym64 {
            st_name: read_u32_le(sym_bytes, b)?,
            st_shndx: read_u16_le(sym_bytes, b + 6)?,
            st_value: read_u64_le(sym_bytes, b + 8)?,
        };
        if sym.st_shndx != SHN_UNDEF {
            if let Ok(name) = read_cstr(sym_strtab, sym.st_name as usize) {
                if name == "__rkext_module_init" {
                    if let Some(sec_base) = sec_module_offset
                        .get(sym.st_shndx as usize)
                        .and_then(|x| *x)
                    {
                        let val_usz = usize::try_from(sym.st_value).map_err(|_| RkextLoadError::OutOfBoundsOffset)?;
                        entry_offset_opt = Some(sec_base.checked_add(val_usz).ok_or(RkextLoadError::OutOfBoundsOffset)?);
                    }
                }
            }
        }
        syms.push(sym);
    }

    let entry_offset = entry_offset_opt.ok_or(RkextLoadError::MissingEntrySymbol)?;

    // Resolve relocations (`SHT_RELA`) targeting allocated sections.
    let mut relocs: Vec<VerifiedRelocPatch> = Vec::new();
    // Cache `(sym_idx -> got_module_offset)` so multiple GOTPCREL calls share one GOT slot.
    let mut got_map: Vec<(usize, usize)> = Vec::new();

    for rela_sh in shdrs.iter().filter(|s| s.sh_type == SHT_RELA) {
        let target_sec_idx = rela_sh.sh_info as usize;
        let Some(target_sec_base) = sec_module_offset.get(target_sec_idx).and_then(|x| *x) else {
            // Skip relocations for non-allocated sections (e.g., `.eh_frame` or debug info).
            continue;
        };
        if rela_sh.sh_entsize < 24 {
            return Err(RkextLoadError::InvalidElfHeader);
        }
        let rela_bytes = elf
            .get(rela_sh.sh_offset..rela_sh.sh_offset.saturating_add(rela_sh.sh_size))
            .ok_or(RkextLoadError::TruncatedElf)?;
        let count = rela_sh.sh_size / rela_sh.sh_entsize;

        for r_i in 0..count {
            let rb = r_i * rela_sh.sh_entsize;
            let r_offset = read_u64_le(rela_bytes, rb)? as usize;
            let r_info = read_u64_le(rela_bytes, rb + 8)?;
            let r_addend = read_i64_le(rela_bytes, rb + 16)?;

            let r_type = (r_info & 0xFFFF_FFFF) as u32;
            if r_type == R_X86_64_NONE {
                continue;
            }
            let sym_idx = (r_info >> 32) as usize;
            let sym = syms.get(sym_idx).ok_or(RkextLoadError::OutOfBoundsOffset)?;

            let (sym_addr, is_mod_rel) = resolve_symbol(sym, sym_strtab, &sec_module_offset, allowlist)?;
            let patch_offset = target_sec_base
                .checked_add(r_offset)
                .ok_or(RkextLoadError::OutOfBoundsOffset)?;

            match r_type {
                R_X86_64_64 => relocs.push(VerifiedRelocPatch {
                    patch_offset,
                    target_addr: sym_addr,
                    is_module_relative_target: is_mod_rel,
                    addend: r_addend,
                    kind: RelocKind::Abs64,
                }),
                R_X86_64_PC32 | R_X86_64_PLT32 => relocs.push(VerifiedRelocPatch {
                    patch_offset,
                    target_addr: sym_addr,
                    is_module_relative_target: is_mod_rel,
                    addend: r_addend,
                    kind: RelocKind::Rel32,
                }),
                R_X86_64_32 => relocs.push(VerifiedRelocPatch {
                    patch_offset,
                    target_addr: sym_addr,
                    is_module_relative_target: is_mod_rel,
                    addend: r_addend,
                    kind: RelocKind::Unsigned32,
                }),
                R_X86_64_32S => relocs.push(VerifiedRelocPatch {
                    patch_offset,
                    target_addr: sym_addr,
                    is_module_relative_target: is_mod_rel,
                    addend: r_addend,
                    kind: RelocKind::Signed32,
                }),
                R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                    let got_mod_offset = if let Some(&(_, existing)) =
                        got_map.iter().find(|&&(s_i, _)| s_i == sym_idx)
                    {
                        existing
                    } else {
                        let slot_idx = got_map.len();
                        if slot_idx >= max_got_slots {
                            return Err(RkextLoadError::OutOfBoundsOffset);
                        }
                        let off = ro_base_byte + got_start_in_ro + slot_idx * 8;
                        // Emit an `Abs64` relocation to populate this GOT slot before locking RO (`R--`)!
                        relocs.push(VerifiedRelocPatch {
                            patch_offset: off,
                            target_addr: sym_addr,
                            is_module_relative_target: is_mod_rel,
                            addend: 0,
                            kind: RelocKind::Abs64,
                        });
                        got_map.push((sym_idx, off));
                        off
                    };

                    relocs.push(VerifiedRelocPatch {
                        patch_offset,
                        target_addr: got_mod_offset as u64,
                        is_module_relative_target: true,
                        addend: r_addend,
                        kind: RelocKind::Rel32,
                    });
                }
                other => return Err(RkextLoadError::UnsupportedRelocation(other)),
            }
        }
    }

    let mut load_descs = Vec::with_capacity(3);
    load_descs.push(SectionLoadDesc {
        page_offset: 0,
        num_pages: rx_pages,
        data: &rx_buf,
        protection: SectionProtection::ReadExecute,
    });
    load_descs.push(SectionLoadDesc {
        page_offset: rx_pages,
        num_pages: ro_pages,
        data: &ro_buf,
        protection: SectionProtection::ReadOnly,
    });
    if rw_pages > 0 {
        load_descs.push(SectionLoadDesc {
            page_offset: rx_pages + ro_pages,
            num_pages: rw_pages,
            data: &rw_buf,
            protection: SectionProtection::ReadWrite,
        });
    }

    let image = materialize_kmod_image(total_pages, &load_descs, &relocs, entry_offset)
        .map_err(RkextLoadError::HalMaterialize)?;

    Ok(LoadedRkextModule { metadata, image })
}

fn append_section_aligned(
    elf: &[u8],
    sh: &Shdr64,
    bucket: &mut Vec<u8>,
) -> Result<usize, RkextLoadError> {
    const MAX_BUCKET_BYTES: usize = 64 * 1024 * 1024;
    let align = sh.sh_addralign.max(1);
    if !align.is_power_of_two() || align > PAGE_SIZE {
        return Err(RkextLoadError::InvalidElfHeader);
    }
    let rem = bucket.len() % align;
    if rem != 0 {
        let padded = bucket.len().checked_add(align - rem).ok_or(RkextLoadError::OutOfBoundsOffset)?;
        if padded > MAX_BUCKET_BYTES {
            return Err(RkextLoadError::OutOfBoundsOffset);
        }
        bucket.resize(padded, 0);
    }
    let start_off = bucket.len();
    let end_off = start_off.checked_add(sh.sh_size).ok_or(RkextLoadError::OutOfBoundsOffset)?;
    if end_off > MAX_BUCKET_BYTES {
        return Err(RkextLoadError::OutOfBoundsOffset);
    }
    if sh.sh_type == SHT_NOBITS {
        bucket.resize(end_off, 0);
    } else if sh.sh_type == SHT_PROGBITS || sh.sh_size > 0 {
        let file_end = sh.sh_offset.checked_add(sh.sh_size).ok_or(RkextLoadError::TruncatedElf)?;
        let bytes = elf.get(sh.sh_offset..file_end).ok_or(RkextLoadError::TruncatedElf)?;
        bucket.extend_from_slice(bytes);
    }
    Ok(start_off)
}

fn resolve_symbol(
    sym: &Sym64,
    sym_strtab: &[u8],
    sec_module_offset: &[Option<usize>],
    allowlist: &[AllowedKernelSymbol],
) -> Result<(u64, bool), RkextLoadError> {
    if sym.st_shndx == SHN_UNDEF {
        let name = read_cstr(sym_strtab, sym.st_name as usize)?;
        if let Some(allowed) = allowlist.iter().find(|a| a.name == name) {
            return Ok((allowed.addr, false));
        }
        return Err(RkextLoadError::DisallowedExternalSymbol(name.to_string()));
    }
    if sym.st_shndx == SHN_ABS {
        return Ok((sym.st_value, false));
    }
    let sec_base = sec_module_offset
        .get(sym.st_shndx as usize)
        .and_then(|x| *x)
        .ok_or(RkextLoadError::OutOfBoundsOffset)?;
    let addr = (sec_base as u64).checked_add(sym.st_value).ok_or(RkextLoadError::OutOfBoundsOffset)?;
    Ok((addr, true))
}

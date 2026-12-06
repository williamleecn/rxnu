#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-rkext-loader` — 100% `#![forbid(unsafe_code)]` dynamic ELF64 `ET_REL` (`.rkext`)
//! parser, ABI fingerprint verifier, symbol-allowlist validator, and `W^X` relocation planner.
//!
//! Inspired by Theseus OS (`mod_mgmt` / `CrateNamespace`), adapted to RXNU's Framekernel TCB:
//! all byte parsing, symbol checks, GOT synthesis, and relocation offset math happen here in
//! pure Safe Rust, handing only bounds-checked descriptors to `rxnu_hal::kmod::materialize_kmod_image`.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::RIO_KIT_ABI_FINGERPRINT;
use rxnu_hal::kmod::{
     materialize_kmod_image, AllowedKernelSymbol, LoadedKmodImage, RelocKind, SectionLoadDesc,
    SectionProtection, VerifiedRelocPatch, RKEXT_META_MAGIC,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::HalError;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const EM_X86_64: u16 = 62;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RkextLoadError {
    TruncatedElf,
    InvalidElfHeader,
    MissingSectionStrtab,
    MissingMetadataSection,
    InvalidMetadataMagic,
    AbiFingerprintMismatch { expected: u64, found: u64 },
    MissingSymtab,
    MissingEntrySymbol,
    DisallowedExternalSymbol(String),
    UnsupportedRelocation(u32),
    OutOfBoundsOffset,
    HalMaterialize(HalError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RkextMetadata {
    pub abi_fingerprint: u64,
    pub module_name: String,
    pub bundle_id: String,
}

pub struct LoadedRkextModule {
    pub metadata: RkextMetadata,
    image: LoadedKmodImage,
}

impl LoadedRkextModule {
    #[inline]
    pub fn base_vaddr(&self) -> u64 {
        self.image.base_vaddr()
    }

    #[inline]
    pub fn entry_vaddr(&self) -> u64 {
        self.image.entry_vaddr()
    }

    #[inline]
    pub fn mapped_size_bytes(&self) -> usize {
        self.image.size_bytes()
    }

    pub fn run_init<Ctx>(&self, ctx: &Ctx) -> Result<(), i32> {
        let rc = self.image.invoke_entry_with_context(ctx);
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    }
}

#[derive(Clone, Copy)]
struct Shdr64 {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: usize,
    sh_size: usize,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: usize,
    sh_entsize: usize,
}

#[derive(Clone, Copy)]
struct Sym64 {
    st_name: u32,
    st_shndx: u16,
    st_value: u64,
}

fn read_u16_le(b: &[u8], off: usize) -> Result<u16, RkextLoadError> {
    let s = b.get(off..off + 2).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, RkextLoadError> {
    let s = b.get(off..off + 4).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64, RkextLoadError> {
    let s = b.get(off..off + 8).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_le(b: &[u8], off: usize) -> Result<i64, RkextLoadError> {
    Ok(read_u64_le(b, off)? as i64)
}

fn read_cstr<'a>(strtab: &'a [u8], name_off: usize) -> Result<&'a str, RkextLoadError> {
    let tail = strtab
        .get(name_off..)
        .ok_or(RkextLoadError::OutOfBoundsOffset)?;
    let nul = tail
        .iter()
        .position(|&c| c == 0)
        .ok_or(RkextLoadError::OutOfBoundsOffset)?;
    core::str::from_utf8(&tail[..nul]).map_err(|_| RkextLoadError::InvalidElfHeader)
}

fn trim_fixed_nul_ascii(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..len])
        .unwrap_or("<invalid>")
        .to_string()
}

/// Parses Only `.rkext.meta` without mapping into kernel memory (useful for inspection & unit tests).
pub fn inspect_rkext_metadata(elf_bytes: &[u8]) -> Result<RkextMetadata, RkextLoadError> {
    let (_, shdrs, shstrtab) = parse_elf64_headers(elf_bytes)?;
    extract_and_verify_metadata(elf_bytes, &shdrs, shstrtab)
}

fn parse_elf64_headers(
    elf: &[u8],
) -> Result<(usize, Vec<Shdr64>, &[u8]), RkextLoadError> {
    if elf.len() < 64 {
        return Err(RkextLoadError::TruncatedElf);
    }
    if elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 || elf[5] != ELFDATA2LSB {
        return Err(RkextLoadError::InvalidElfHeader);
    }
    let e_type = read_u16_le(elf, 16)?;
    let e_machine = read_u16_le(elf, 18)?;
    if e_type != ET_REL || e_machine != EM_X86_64 {
        return Err(RkextLoadError::InvalidElfHeader);
    }

    let e_shoff = read_u64_le(elf, 40)? as usize;
    let e_shentsize = read_u16_le(elf, 58)? as usize;
    let e_shnum = read_u16_le(elf, 60)? as usize;
    let e_shstrndx = read_u16_le(elf, 62)? as usize;

    if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err(RkextLoadError::InvalidElfHeader);
    }
    let sh_end = e_shoff
        .checked_add(e_shentsize.saturating_mul(e_shnum))
        .ok_or(RkextLoadError::TruncatedElf)?;
    if sh_end > elf.len() {
        return Err(RkextLoadError::TruncatedElf);
    }

    let mut shdrs = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        shdrs.push(Shdr64 {
            sh_name: read_u32_le(elf, base)?,
            sh_type: read_u32_le(elf, base + 4)?,
            sh_flags: read_u64_le(elf, base + 8)?,
            sh_offset: read_u64_le(elf, base + 24)? as usize,
            sh_size: read_u64_le(elf, base + 32)? as usize,
            sh_link: read_u32_le(elf, base + 40)?,
            sh_info: read_u32_le(elf, base + 44)?,
            sh_addralign: (read_u64_le(elf, base + 48)? as usize).max(1),
            sh_entsize: read_u64_le(elf, base + 56)? as usize,
        });
    }

    let str_sh = shdrs
        .get(e_shstrndx)
        .ok_or(RkextLoadError::MissingSectionStrtab)?;
    let shstrtab = elf
        .get(str_sh.sh_offset..str_sh.sh_offset.saturating_add(str_sh.sh_size))
        .ok_or(RkextLoadError::MissingSectionStrtab)?;

    Ok((e_shstrndx, shdrs, shstrtab))
}

fn extract_and_verify_metadata(
    elf: &[u8],
    shdrs: &[Shdr64],
    shstrtab: &[u8],
) -> Result<RkextMetadata, RkextLoadError> {
    for sh in shdrs {
        let Ok(sec_name) = read_cstr(shstrtab, sh.sh_name as usize) else {
            continue;
        };
        if sec_name == ".rkext.meta" {
            // sizeof(RkextMetaHeader) == 8 + 8 + 32 + 64 = 112 bytes
            if sh.sh_size < 112 {
                return Err(RkextLoadError::MissingMetadataSection);
            }
            let raw = elf
                .get(sh.sh_offset..sh.sh_offset + 112)
                .ok_or(RkextLoadError::TruncatedElf)?;
            if raw[0..8] != RKEXT_META_MAGIC {
                return Err(RkextLoadError::InvalidMetadataMagic);
            }
            let fp = read_u64_le(raw, 8)?;
            if fp != RIO_KIT_ABI_FINGERPRINT {
                return Err(RkextLoadError::AbiFingerprintMismatch {
                    expected: RIO_KIT_ABI_FINGERPRINT,
                    found: fp,
                });
            }
            return Ok(RkextMetadata {
                abi_fingerprint: fp,
                module_name: trim_fixed_nul_ascii(&raw[16..48]),
                bundle_id: trim_fixed_nul_ascii(&raw[48..112]),
            });
        }
    }
    Err(RkextLoadError::MissingMetadataSection)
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
    ro_buf.resize(got_start_in_ro + max_got_slots * 8, 0);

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
    let total_pages = rx_pages + ro_pages + rw_pages;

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
                        entry_offset_opt = Some(sec_base + (sym.st_value as usize));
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
                R_X86_64_32 | R_X86_64_32S => relocs.push(VerifiedRelocPatch {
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
    let align = sh.sh_addralign.max(1);
    let rem = bucket.len() % align;
    if rem != 0 {
        bucket.resize(bucket.len() + (align - rem), 0);
    }
    let start_off = bucket.len();
    if sh.sh_type == SHT_NOBITS {
        bucket.resize(start_off + sh.sh_size, 0);
    } else if sh.sh_type == SHT_PROGBITS || sh.sh_size > 0 {
        let bytes = elf
            .get(sh.sh_offset..sh.sh_offset.saturating_add(sh.sh_size))
            .ok_or(RkextLoadError::TruncatedElf)?;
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
    Ok(((sec_base as u64) + sym.st_value, true))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reject_invalid_or_truncated_elf() {
        assert_eq!(inspect_rkext_metadata(b"short"), Err(RkextLoadError::TruncatedElf));
        assert_eq!(inspect_rkext_metadata(&[0u8; 128]), Err(RkextLoadError::InvalidElfHeader));
    }
}

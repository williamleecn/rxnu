#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-rkext-loader` — 100% `#![forbid(unsafe_code)]` dynamic ELF64 `ET_REL` (`.rkext`)
//! parser, ABI fingerprint verifier, symbol-allowlist validator, and `W^X` relocation planner.
//! 
//! Inspired by Theseus OS (`mod_mgmt` / `CrateNamespace`), adapted to RXNU's Framekernel TCB:
//! all byte parsing, symbol checks, GOT synthesis, and relocation offset math happen here in
//! pure Safe Rust, handing only bounds-checked descriptors to `rxnu_hal::kmod::materialize_kmod_image`.

extern crate alloc;

mod relocate;
pub use self::relocate::load_rkext_elf;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rio_kit::RIO_KIT_ABI_FINGERPRINT;
use rxnu_hal::kmod::{LoadedKmodImage, RKEXT_META_MAGIC};
use rxnu_hal::HalError;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const EM_X86_64: u16 = 62;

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
    pub(crate) image: LoadedKmodImage,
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
pub(crate) struct Shdr64 {
    pub(crate) sh_name: u32,
    pub(crate) sh_type: u32,
    pub(crate) sh_flags: u64,
    pub(crate) sh_offset: usize,
    pub(crate) sh_size: usize,
    pub(crate) sh_link: u32,
    pub(crate) sh_info: u32,
    pub(crate) sh_addralign: usize,
    pub(crate) sh_entsize: usize,
}


pub(crate) fn read_u16_le(b: &[u8], off: usize) -> Result<u16, RkextLoadError> {
    let s = b.get(off..off + 2).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32_le(b: &[u8], off: usize) -> Result<u32, RkextLoadError> {
    let s = b.get(off..off + 4).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64_le(b: &[u8], off: usize) -> Result<u64, RkextLoadError> {
    let s = b.get(off..off + 8).ok_or(RkextLoadError::TruncatedElf)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}


pub(crate) fn read_cstr<'a>(strtab: &'a [u8], name_off: usize) -> Result<&'a str, RkextLoadError> {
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

pub(crate) fn parse_elf64_headers(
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

pub(crate) fn extract_and_verify_metadata(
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

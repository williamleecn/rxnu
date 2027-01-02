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

pub mod macho_fat_fixups;
pub use self::macho_fat_fixups::*;

pub mod mh_fileset_kc_darwin25;
pub mod codesig_superblob_der_darwin25;
pub mod mach_loader_nlist_reloc_darwin25;
pub mod dyld_exports_trie_funcstarts;
pub mod macho_lcnote_linkeropt_atom;
pub mod dyld_shared_cache_slide_spec;
pub mod dyld_subcache_chained_matrix_spec;
pub mod universal2_arch_grading_spec;
pub mod dyld_kernel_fixups_ndr_darwin25;
pub mod kern_machhdr_ptrauth_migerr_darwin25;
pub mod pexpert_dt_clut_libkern_darwin25;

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

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/loader.h` constants (xnu-12377.121.6)
// ---------------------------------------------------------------------------

pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;

pub const MH_OBJECT: u32 = 0x1;
pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_DYLINKER: u32 = 0x7;
pub const MH_BUNDLE: u32 = 0x8;
pub const MH_KEXT_BUNDLE: u32 = 0xB;
pub const MH_FILESET: u32 = 0xC;

pub const MH_NOUNDEFS: u32 = 0x0000_0001;
pub const MH_INCRLINK: u32 = 0x0000_0002;
pub const MH_DYLDLINK: u32 = 0x0000_0004;
pub const MH_BINDATLOAD: u32 = 0x0000_0008;
pub const MH_TWOLEVEL: u32 = 0x0000_0080;
pub const MH_FORCE_FLAT: u32 = 0x0000_0100;
pub const MH_PIE: u32 = 0x0020_0000;
pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x0080_0000;
pub const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;
pub const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;

pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_DYSYMTAB: u32 = 0xB;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1B;
pub const LC_CODE_SIGNATURE: u32 = 0x1D;
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1E;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;
pub const LC_FILESET_ENTRY: u32 = 0x35 | LC_REQ_DYLD;

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/nlist.h` masks (xnu-12377.121.6)
// ---------------------------------------------------------------------------

pub const N_STAB: u8 = 0xe0;
pub const N_PEXT: u8 = 0x10;
pub const N_TYPE: u8 = 0x0e;
pub const N_EXT: u8 = 0x01;

pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_SECT: u8 = 0xe;
pub const N_PBUD: u8 = 0xc;
pub const N_INDR: u8 = 0xa;

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/x86_64/reloc.h` types (xnu-12377.121.6)
// ---------------------------------------------------------------------------

pub const X86_64_RELOC_UNSIGNED: u32 = 0;
pub const X86_64_RELOC_SIGNED: u32 = 1;
pub const X86_64_RELOC_BRANCH: u32 = 2;
pub const X86_64_RELOC_GOT_LOAD: u32 = 3;
pub const X86_64_RELOC_GOT: u32 = 4;
pub const X86_64_RELOC_SUBTRACTOR: u32 = 5;
pub const X86_64_RELOC_SIGNED_1: u32 = 6;
pub const X86_64_RELOC_SIGNED_2: u32 = 7;
pub const X86_64_RELOC_SIGNED_4: u32 = 8;
pub const X86_64_RELOC_TLV: u32 = 9;

// ---------------------------------------------------------------------------
// Darwin 25 `osfmk/mach/kmod.h` & `libkern/OSKextLib{,Private}.h` constants
// ---------------------------------------------------------------------------

pub const KMOD_MAX_NAME: usize = 64;
pub const KMOD_INFO_VERSION: u32 = 1;

/// Invalid load tag sentinel (`0`) for RXNU Wave 22 compatibility.
#[allow(non_upper_case_globals)]
pub const KOSKextLoadTagInvalid: u32 = 0;

/// Exact Darwin 25 `kOSKextInvalidLoadTag` (`(OSKextLoadTag)(-1)`) from `OSKextLib.h`.
#[allow(non_upper_case_globals)]
pub const kOSKextInvalidLoadTag: u32 = u32::MAX;

#[allow(non_upper_case_globals)]
pub const kCFBundleIdentifierKey: &str = "CFBundleIdentifier";
#[allow(non_upper_case_globals)]
pub const kCFBundleVersionKey: &str = "CFBundleVersion";
#[allow(non_upper_case_globals)]
pub const kOSBundleUUIDKey: &str = "OSBundleUUID";
#[allow(non_upper_case_globals)]
pub const kOSBundleLoadTagKey: &str = "OSBundleLoadTag";
#[allow(non_upper_case_globals)]
pub const kOSBundleLoadAddressKey: &str = "OSBundleLoadAddress";
#[allow(non_upper_case_globals)]
pub const kOSBundleLoadSizeKey: &str = "OSBundleLoadSize";
#[allow(non_upper_case_globals)]
pub const kOSBundleWiredSizeKey: &str = "OSBundleWiredSize";
#[allow(non_upper_case_globals)]
pub const kOSBundleDependenciesKey: &str = "OSBundleDependencies";

#[allow(non_upper_case_globals)]
pub const kOSKextBundleIDKey: &str = kCFBundleIdentifierKey;
#[allow(non_upper_case_globals)]
pub const kOSKextVersionKey: &str = kCFBundleVersionKey;
#[allow(non_upper_case_globals)]
pub const kOSKextLoadTagKey: &str = kOSBundleLoadTagKey;
#[allow(non_upper_case_globals)]
pub const kOSKextLoadAddressKey: &str = kOSBundleLoadAddressKey;
#[allow(non_upper_case_globals)]
pub const kOSKextLoadSizeKey: &str = kOSBundleLoadSizeKey;
#[allow(non_upper_case_globals)]
pub const kOSKextWiredSizeKey: &str = kOSBundleWiredSizeKey;
#[allow(non_upper_case_globals)]
pub const kOSKextUUIDKey: &str = kOSBundleUUIDKey;
#[allow(non_upper_case_globals)]
pub const kOSKextDependenciesKey: &str = kOSBundleDependenciesKey;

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

#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `EXTERNAL_HEADERS/mach-o/{fat,fixup-chains,stab}.h`
//! constants and pure Safe-Rust parsers/decoders for `rxnu-rkext-loader`.

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/fat.h` (plus standard 64-bit fat header)
// ---------------------------------------------------------------------------

pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

pub const FAT_HEADER_SIZE: usize = 8;
pub const FAT_ARCH_SIZE: usize = 20;
pub const FAT_ARCH_64_SIZE: usize = 32;
pub const MAX_FAT_ARCHES: usize = 32;

/// Validation errors returned when parsing big-endian Mach-O fat headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatMachoError {
    Truncated,
    InvalidMagic(u32),
    TooManyArches(u32),
    SliceOutOfBounds,
    InvalidAlignment(u32),
}

/// Normalized descriptor for one slice inside a 32-bit or 64-bit fat Mach-O container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatArchDescriptor {
    pub cputype: i32,
    pub cpusubtype: i32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
    pub is_64: bool,
}

#[inline]
fn read_u32_be(bytes: &[u8], off: usize) -> Result<u32, FatMachoError> {
    let end = off.checked_add(4).ok_or(FatMachoError::Truncated)?;
    let s = bytes.get(off..end).ok_or(FatMachoError::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_i32_be(bytes: &[u8], off: usize) -> Result<i32, FatMachoError> {
    read_u32_be(bytes, off).map(|v| v as i32)
}

#[inline]
fn read_u64_be(bytes: &[u8], off: usize) -> Result<u64, FatMachoError> {
    let end = off.checked_add(8).ok_or(FatMachoError::Truncated)?;
    let s = bytes.get(off..end).ok_or(FatMachoError::Truncated)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses big-endian `fat_header` + `fat_arch` / `fat_arch_64` descriptors.
///
/// Enforces arch count bounds (`<= MAX_FAT_ARCHES`), checked `offset + size <= bytes.len()`,
/// and power-of-two alignment exponent bounds (`align <= 32`).
pub fn parse_fat_macho_headers(bytes: &[u8]) -> Result<Vec<FatArchDescriptor>, FatMachoError> {
    if bytes.len() < FAT_HEADER_SIZE {
        return Err(FatMachoError::Truncated);
    }

    let magic = read_u32_be(bytes, 0)?;
    let is_64 = match magic {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        other => return Err(FatMachoError::InvalidMagic(other)),
    };

    let nfat_arch = read_u32_be(bytes, 4)?;
    let arch_count = nfat_arch as usize;
    if arch_count > MAX_FAT_ARCHES {
        return Err(FatMachoError::TooManyArches(nfat_arch));
    }

    let entry_size = if is_64 { FAT_ARCH_64_SIZE } else { FAT_ARCH_SIZE };
    let table_bytes = arch_count
        .checked_mul(entry_size)
        .ok_or(FatMachoError::Truncated)?;
    let table_end = FAT_HEADER_SIZE
        .checked_add(table_bytes)
        .ok_or(FatMachoError::Truncated)?;
    if table_end > bytes.len() {
        return Err(FatMachoError::Truncated);
    }

    let total_len = bytes.len() as u64;
    let mut arches = Vec::with_capacity(arch_count);
    for i in 0..arch_count {
        let base = FAT_HEADER_SIZE + i * entry_size;
        let desc = if is_64 {
            let cputype = read_i32_be(bytes, base)?;
            let cpusubtype = read_i32_be(bytes, base + 4)?;
            let offset = read_u64_be(bytes, base + 8)?;
            let size = read_u64_be(bytes, base + 16)?;
            let align = read_u32_be(bytes, base + 24)?;
            FatArchDescriptor {
                cputype,
                cpusubtype,
                offset,
                size,
                align,
                is_64: true,
            }
        } else {
            let cputype = read_i32_be(bytes, base)?;
            let cpusubtype = read_i32_be(bytes, base + 4)?;
            let offset = u64::from(read_u32_be(bytes, base + 8)?);
            let size = u64::from(read_u32_be(bytes, base + 12)?);
            let align = read_u32_be(bytes, base + 16)?;
            FatArchDescriptor {
                cputype,
                cpusubtype,
                offset,
                size,
                align,
                is_64: false,
            }
        };

        if desc.align > 32 {
            return Err(FatMachoError::InvalidAlignment(desc.align));
        }
        let end = desc
            .offset
            .checked_add(desc.size)
            .ok_or(FatMachoError::SliceOutOfBounds)?;
        if end > total_len {
            return Err(FatMachoError::SliceOutOfBounds);
        }
        arches.push(desc);
    }

    Ok(arches)
}

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/fixup-chains.h`
// ---------------------------------------------------------------------------

pub const DYLD_CHAINED_FIXUPS_VERSION: u32 = 0;

pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
pub const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_32: u16 = 3;
pub const DYLD_CHAINED_PTR_32_CACHE: u16 = 4;
pub const DYLD_CHAINED_PTR_32_FIRMWARE: u16 = 5;
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
pub const DYLD_CHAINED_PTR_ARM64E_OFFSET: u16 = 7;
pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
pub const DYLD_CHAINED_PTR_ARM64E_FIRMWARE: u16 = 10;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;
pub const DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE: u16 = 13;

pub const DYLD_CHAINED_IMPORT: u32 = 1;
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

pub const DYLD_CHAINED_SYMBOLS_UNCOMPRESSED: u32 = 0;
pub const DYLD_CHAINED_SYMBOLS_ZLIB: u32 = 1;

/// Returns the byte stride for `dyld_chained_starts_in_segment.pointer_format`.
pub const fn dyld_chained_ptr_stride(pointer_format: u16) -> Option<usize> {
    match pointer_format {
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24
        | DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE => Some(8),
        DYLD_CHAINED_PTR_64
        | DYLD_CHAINED_PTR_32
        | DYLD_CHAINED_PTR_32_CACHE
        | DYLD_CHAINED_PTR_32_FIRMWARE
        | DYLD_CHAINED_PTR_64_OFFSET
        | DYLD_CHAINED_PTR_ARM64E_KERNEL
        | DYLD_CHAINED_PTR_64_KERNEL_CACHE
        | DYLD_CHAINED_PTR_ARM64E_FIRMWARE => Some(4),
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Some(1),
        _ => None,
    }
}

/// Decoded `dyld_chained_ptr_64_rebase` / `dyld_chained_ptr_64_bind` slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainedPtr64Decoded {
    Rebase { target: u64, high8: u8, next: u16 },
    Bind { ordinal: u32, addend: u8, next: u16 },
}

/// Decodes a 64-bit chained fixup slot for `DYLD_CHAINED_PTR_64` or `DYLD_CHAINED_PTR_64_OFFSET`.
pub const fn decode_dyld_chained_ptr_64(
    raw: u64,
    pointer_format: u16,
) -> Option<ChainedPtr64Decoded> {
    if pointer_format != DYLD_CHAINED_PTR_64 && pointer_format != DYLD_CHAINED_PTR_64_OFFSET {
        return None;
    }

    let next = ((raw >> 51) & 0x0FFF) as u16;
    if (raw >> 63) != 0 {
        let ordinal = (raw & 0x00FF_FFFF) as u32;
        let addend = ((raw >> 24) & 0xFF) as u8;
        Some(ChainedPtr64Decoded::Bind {
            ordinal,
            addend,
            next,
        })
    } else {
        let target = raw & 0x000F_FFFF_FFFF;
        let high8 = ((raw >> 36) & 0xFF) as u8;
        Some(ChainedPtr64Decoded::Rebase {
            target,
            high8,
            next,
        })
    }
}

// ---------------------------------------------------------------------------
// Darwin 25 `EXTERNAL_HEADERS/mach-o/stab.h` symbolic debugger `n_type` codes
// ---------------------------------------------------------------------------

pub const N_GSYM: u8 = 0x20;
pub const N_FNAME: u8 = 0x22;
pub const N_FUN: u8 = 0x24;
pub const N_STSYM: u8 = 0x26;
pub const N_LCSYM: u8 = 0x28;
pub const N_BNSYM: u8 = 0x2e;
pub const N_PC: u8 = 0x30;
pub const N_AST: u8 = 0x32;
pub const N_OPT: u8 = 0x3c;
pub const N_RSYM: u8 = 0x40;
pub const N_SLINE: u8 = 0x44;
pub const N_ENSYM: u8 = 0x4e;
pub const N_SSYM: u8 = 0x60;
pub const N_SO: u8 = 0x64;
pub const N_OSO: u8 = 0x66;
pub const N_LSYM: u8 = 0x80;
pub const N_BINCL: u8 = 0x82;
pub const N_SOL: u8 = 0x84;
pub const N_PARAMS: u8 = 0x86;
pub const N_VERSION: u8 = 0x88;
pub const N_OLEVEL: u8 = 0x8a;
pub const N_PSYM: u8 = 0xa0;
pub const N_EINCL: u8 = 0xa2;
pub const N_ENTRY: u8 = 0xa4;
pub const N_LBRAC: u8 = 0xc0;
pub const N_EXCL: u8 = 0xc2;
pub const N_RBRAC: u8 = 0xe0;
pub const N_BCOMM: u8 = 0xe2;
pub const N_ECOMM: u8 = 0xe4;
pub const N_ECOML: u8 = 0xe8;
pub const N_LENG: u8 = 0xfe;

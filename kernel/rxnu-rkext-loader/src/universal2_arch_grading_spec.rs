#![forbid(unsafe_code)]

//! Mach-O Universal2 (`FAT_MAGIC` / `FAT_MAGIC_64`) architecture grading & best-slice selector,
//! aligned with `xnu-12377.121.6/bsd/kern/mach_fat.h` and `osfmk/mach/machine.h`.

use alloc::vec::Vec;

use crate::macho_fat_fixups::{FAT_MAGIC, FAT_MAGIC_64, MAX_FAT_ARCHES};

pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
pub const CPU_TYPE_X86_64: u32 = 7 | CPU_ARCH_ABI64;
pub const CPU_TYPE_ARM64: u32 = 12 | CPU_ARCH_ABI64;

pub const CPU_SUBTYPE_MASK: u32 = 0xFF00_0000;
pub const CPU_SUBTYPE_LIB64: u32 = 0x8000_0000;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const CPU_SUBTYPE_X86_64_H: u32 = 8;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;

pub const FAT_HEADER_SIZE: usize = 8;
pub const FAT_ARCH_SIZE: usize = 20;
pub const FAT_ARCH_64_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatGradeError {
    BufferTooShort,
    InvalidMagic(u32),
    TooManyArches(usize),
    OutOfBounds,
    UnalignedSlice { index: usize, offset: u64, align_pow2: u32 },
    OverlappingSlices(usize, usize),
    NoCompatibleSlice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatArchSlice {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

fn r_be_u32(b: &[u8], off: usize) -> Result<u32, FatGradeError> {
    let s = b.get(off..off + 4).ok_or(FatGradeError::BufferTooShort)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_be_u64(b: &[u8], off: usize) -> Result<u64, FatGradeError> {
    let s = b.get(off..off + 8).ok_or(FatGradeError::BufferTooShort)?;
    Ok(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Parses and validates a big-endian `fat_header` + `fat_arch` / `fat_arch_64` table.
pub fn parse_and_validate_fat_slices(bytes: &[u8], file_len: u64) -> Result<Vec<FatArchSlice>, FatGradeError> {
    let magic = r_be_u32(bytes, 0)?;
    let is_64 = match magic {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        other => return Err(FatGradeError::InvalidMagic(other)),
    };
    let nfat_arch = r_be_u32(bytes, 4)? as usize;
    if nfat_arch > MAX_FAT_ARCHES {
        return Err(FatGradeError::TooManyArches(nfat_arch));
    }
    let entry_size = if is_64 { FAT_ARCH_64_SIZE } else { FAT_ARCH_SIZE };
    let mut slices = Vec::with_capacity(nfat_arch);

    for i in 0..nfat_arch {
        let base = FAT_HEADER_SIZE + i * entry_size;
        let cputype = r_be_u32(bytes, base)?;
        let cpusubtype = r_be_u32(bytes, base + 4)?;
        let (offset, size, align) = if is_64 {
            (r_be_u64(bytes, base + 8)?, r_be_u64(bytes, base + 16)?, r_be_u32(bytes, base + 24)?)
        } else {
            (r_be_u32(bytes, base + 8)? as u64, r_be_u32(bytes, base + 12)? as u64, r_be_u32(bytes, base + 16)?)
        };
        if align >= 64 {
            return Err(FatGradeError::UnalignedSlice { index: i, offset, align_pow2: align });
        }
        let align_mask = (1u64 << align) - 1;
        if (offset & align_mask) != 0 {
            return Err(FatGradeError::UnalignedSlice { index: i, offset, align_pow2: align });
        }
        let end = offset.checked_add(size).ok_or(FatGradeError::OutOfBounds)?;
        if end > file_len {
            return Err(FatGradeError::OutOfBounds);
        }
        slices.push(FatArchSlice { cputype, cpusubtype, offset, size, align });
    }

    for i in 0..slices.len() {
        let a_start = slices[i].offset;
        let a_end = a_start + slices[i].size;
        for j in (i + 1)..slices.len() {
            let b_start = slices[j].offset;
            let b_end = b_start + slices[j].size;
            if a_start < b_end && b_start < a_end {
                return Err(FatGradeError::OverlappingSlices(i, j));
            }
        }
    }
    Ok(slices)
}

/// Scores a binary `(cpu_type, cpu_subtype)` for an Intel Haswell+ host.
/// - `x86_64h` => `3`
/// - `x86_64_ALL` => `2`
/// - `arm64` / `arm64e` (only when `rosetta_enabled` is true) => `1`
/// - incompatible (`CPU_SUBTYPE_LIB64` set or unsupported arch) => `0`
pub fn grade_binary(cpu_type: u32, cpu_subtype: u32, rosetta_enabled: bool) -> i32 {
    if (cpu_subtype & CPU_SUBTYPE_LIB64) != 0 {
        return 0;
    }
    let sub = cpu_subtype & !CPU_SUBTYPE_MASK;
    match cpu_type {
        CPU_TYPE_X86_64 => match sub {
            CPU_SUBTYPE_X86_64_H => 3,
            CPU_SUBTYPE_X86_64_ALL => 2,
            _ => 0,
        },
        CPU_TYPE_ARM64 if rosetta_enabled => match sub {
            CPU_SUBTYPE_ARM64_ALL | CPU_SUBTYPE_ARM64E => 1,
            _ => 0,
        },
        _ => 0,
    }
}

/// Selects the highest-graded compatible slice from a validated slice list.
pub fn select_best_fat_slice(
    slices: &[FatArchSlice],
    rosetta_enabled: bool,
) -> Result<(usize, FatArchSlice, i32), FatGradeError> {
    let mut best: Option<(usize, FatArchSlice, i32)> = None;
    for (i, &s) in slices.iter().enumerate() {
        let g = grade_binary(s.cputype, s.cpusubtype, rosetta_enabled);
        if g > 0 && best.map(|(_, _, bg)| g > bg).unwrap_or(true) {
            best = Some((i, s, g));
        }
    }
    best.ok_or(FatGradeError::NoCompatibleSlice)
}

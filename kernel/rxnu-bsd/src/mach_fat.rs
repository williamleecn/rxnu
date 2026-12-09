//! Stage M28 (`v4.2.0`) — Universal `Fat Mach-O` (`0xCAFEBABE` 32-bit & `0xCAFEBABF` 64-bit)
//! Architecture Slice Selector & Lazy `FilePageSource` Adapter (`xnu/bsd/kern/mach_fat.c`).

use crate::errno::{BsdResult, Errno};
use crate::macho::CPU_TYPE_X86_64;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource};
use rxnu_mach::KernReturn;

pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const CPU_SUBTYPE_X86_64_H: u32 = 8;
pub const CPU_SUBTYPE_MASK: u32 = 0x00FF_FFFF;
pub const MAX_FAT_ARCH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatArchSlice {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align_pow2: u32,
}

fn read_be_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn score_x86_64_subtype(cpusubtype: u32) -> Option<u32> {
    match cpusubtype & CPU_SUBTYPE_MASK {
        CPU_SUBTYPE_X86_64_H => Some(20),
        CPU_SUBTYPE_X86_64_ALL => Some(10),
        _ => Some(5),
    }
}

/// Parses a `0xCAFEBABE` (`fat_header` + `fat_arch[n]`) or `0xCAFEBABF` (`fat_arch_64[n]`) prefix
/// and selects the best-matching `CPU_TYPE_X86_64` slice within `total_file_len` (`xnu/bsd/kern/mach_fat.c`).
/// Returns `Ok(None)` if `header_bytes` is NOT a Universal Fat binary.
pub fn select_x86_64_fat_slice(
    header_bytes: &[u8],
    total_file_len: u64,
) -> BsdResult<Option<FatArchSlice>> {
    if header_bytes.len() < 8 {
        return Ok(None);
    }
    let magic = read_be_u32(header_bytes, 0).ok_or(Errno::Enoexec)?;
    if magic != FAT_MAGIC && magic != FAT_MAGIC_64 {
        return Ok(None);
    }
    let nfat = read_be_u32(header_bytes, 4).ok_or(Errno::Enoexec)? as usize;
    if nfat == 0 || nfat > MAX_FAT_ARCH {
        return Err(Errno::Enoexec);
    }

    let is_64 = magic == FAT_MAGIC_64;
    let entry_sz = if is_64 { 32usize } else { 20usize };
    let needed = 8usize
        .checked_add(nfat.saturating_mul(entry_sz))
        .ok_or(Errno::Enoexec)?;
    if header_bytes.len() < needed {
        return Err(Errno::Enoexec);
    }

    let mut best: Option<(u32, FatArchSlice)> = None;
    for i in 0..nfat {
        let base = 8 + i * entry_sz;
        let cputype = read_be_u32(header_bytes, base).ok_or(Errno::Enoexec)?;
        let cpusubtype = read_be_u32(header_bytes, base + 4).ok_or(Errno::Enoexec)?;
        let (offset, size, align_pow2) = if is_64 {
            let off = read_be_u64(header_bytes, base + 8).ok_or(Errno::Enoexec)?;
            let sz = read_be_u64(header_bytes, base + 16).ok_or(Errno::Enoexec)?;
            let al = read_be_u32(header_bytes, base + 24).ok_or(Errno::Enoexec)?;
            (off, sz, al)
        } else {
            let off = read_be_u32(header_bytes, base + 8).ok_or(Errno::Enoexec)? as u64;
            let sz = read_be_u32(header_bytes, base + 12).ok_or(Errno::Enoexec)? as u64;
            let al = read_be_u32(header_bytes, base + 16).ok_or(Errno::Enoexec)?;
            (off, sz, al)
        };

        if size < 32 || offset.checked_add(size).ok_or(Errno::Enoexec)? > total_file_len {
            return Err(Errno::Enoexec);
        }
        if cputype == CPU_TYPE_X86_64 {
            if let Some(grade) = score_x86_64_subtype(cpusubtype) {
                let cand = FatArchSlice {
                    cputype,
                    cpusubtype,
                    offset,
                    size,
                    align_pow2,
                };
                if best.map(|(g, _)| grade > g).unwrap_or(true) {
                    best = Some((grade, cand));
                }
            }
        }
    }

    match best {
        Some((_, slice)) => Ok(Some(slice)),
        None => Err(Errno::Ebadarch),
    }
}

/// Unwraps a Universal Fat Mach-O byte slice to its inner `x86_64` thin `Mach-O` slice,
/// or returns `bytes` unchanged if already a thin file.
pub fn unwrap_fat_macho_bytes(bytes: &[u8]) -> BsdResult<&[u8]> {
    if let Some(sl) = select_x86_64_fat_slice(bytes, bytes.len() as u64)? {
        let s = sl.offset as usize;
        let e = s.checked_add(sl.size as usize).ok_or(Errno::Enoexec)?;
        bytes.get(s..e).ok_or(Errno::Enoexec)
    } else {
        Ok(bytes)
    }
}

/// Demand-paged `FilePageSource` window projecting an inner architecture slice `[slice_offset .. slice_offset + slice_size)`.
pub struct FatSlicePageSource {
    cache_id: u64,
    inner: Arc<dyn FilePageSource>,
    slice_offset: u64,
    slice_size: u64,
}

impl FilePageSource for FatSlicePageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        self.slice_size
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if file_offset >= self.slice_size || dst.is_empty() {
            return Ok(0);
        }
        let max_take = ((self.slice_size - file_offset) as usize).min(dst.len());
        let phys_off = self
            .slice_offset
            .checked_add(file_offset)
            .ok_or(KernReturn::InvalidArgument)?;
        self.inner.read_at(phys_off, &mut dst[..max_take])
    }
}

/// Inspects the header of `source`; if Universal Fat (`0xCAFEBABE` / `0xCAFEBABF`), wraps it in `FatSlicePageSource`
/// pointing at the selected `x86_64` slice; otherwise returns `source` untouched.
pub fn unwrap_fat_macho_source(
    source: Arc<dyn FilePageSource>,
) -> BsdResult<Arc<dyn FilePageSource>> {
    let total = source.file_len();
    let probe_len = (total as usize).min(1032);
    if probe_len < 8 {
        return Ok(source);
    }
    let mut hdr = vec![0u8; probe_len];
    let n = source
        .read_at(0, &mut hdr)
        .map_err(Errno::from_kern_return)?;
    if let Some(sl) = select_x86_64_fat_slice(&hdr[..n], total)? {
        Ok(Arc::new(FatSlicePageSource {
            cache_id: alloc_file_page_cache_id(),
            inner: source,
            slice_offset: sl.offset,
            slice_size: sl.size,
        }))
    } else {
        Ok(source)
    }
}

/// Builds a standards-compliant 4KiB-aligned Universal `Fat Mach-O` container (`0xCAFEBABE` or `0xCAFEBABF`)
/// from `(cputype, cpusubtype, slice_bytes)` tuples.
pub fn build_universal_fat_macho(slices: &[(u32, u32, &[u8])], use_fat64: bool) -> Vec<u8> {
    let entry_sz = if use_fat64 { 32usize } else { 20usize };
    let hdr_bytes = 8 + slices.len() * entry_sz;
    let align_bytes = 4096usize;
    let mut cursor = hdr_bytes.div_ceil(align_bytes) * align_bytes;

    let mut offsets = Vec::with_capacity(slices.len());
    for &(_, _, data) in slices {
        cursor = cursor.div_ceil(align_bytes) * align_bytes;
        offsets.push(cursor);
        cursor += data.len();
    }

    let mut out = vec![0u8; cursor];
    let magic = if use_fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());

    for (i, &(cputype, cpusubtype, data)) in slices.iter().enumerate() {
        let base = 8 + i * entry_sz;
        let off = offsets[i];
        out[base..base + 4].copy_from_slice(&cputype.to_be_bytes());
        out[base + 4..base + 8].copy_from_slice(&cpusubtype.to_be_bytes());
        if use_fat64 {
            out[base + 8..base + 16].copy_from_slice(&(off as u64).to_be_bytes());
            out[base + 16..base + 24].copy_from_slice(&(data.len() as u64).to_be_bytes());
            out[base + 24..base + 28].copy_from_slice(&12u32.to_be_bytes()); // 2^12 = 4096
        } else {
            out[base + 8..base + 12].copy_from_slice(&(off as u32).to_be_bytes());
            out[base + 12..base + 16].copy_from_slice(&(data.len() as u32).to_be_bytes());
            out[base + 16..base + 20].copy_from_slice(&12u32.to_be_bytes()); // 2^12 = 4096
        }
        out[off..off + data.len()].copy_from_slice(data);
    }
    out
}

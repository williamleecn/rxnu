#![forbid(unsafe_code)]

//! Apple `dyld` shared cache (`dyld_v1   x86_64`, `dyld_v1  x86_64h`, `dyld_v1  arm64e\0`)
//! header, mapping, image, and slide info v2/v3/v5 rebase specification.

use alloc::string::String;
use alloc::vec::Vec;

pub const DYLD_MAGIC_X86_64: &[u8; 16] = b"dyld_v1   x86_64";
pub const DYLD_MAGIC_X86_64H: &[u8; 16] = b"dyld_v1  x86_64h";
pub const DYLD_MAGIC_ARM64E: &[u8; 16] = b"dyld_v1  arm64e\0";

pub const DYLD_CACHE_TYPE_DEVELOPMENT: u64 = 0;
pub const DYLD_CACHE_TYPE_PRODUCTION: u64 = 1;
pub const DYLD_CACHE_TYPE_MULTI_CACHE: u64 = 2;

pub const DYLD_CACHE_MAPPING_INFO_SIZE: usize = 32;
pub const DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE: usize = 56;
pub const DYLD_CACHE_IMAGE_INFO_SIZE: usize = 32;
pub const DYLD_CACHE_MIN_HEADER_SIZE: usize = 0x1E0;

pub const DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE: u16 = 0x4000;
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldCacheError {
    BufferTooShort,
    InvalidMagic,
    InvalidCacheType(u64),
    SlideOutOfRange { slide: u64, max_slide: u64 },
    OutOfBounds,
    InvalidUtf8,
    UnsupportedSlideVersion(u32),
    InvalidPageSize(u32),
    AddressNotMapped(u64),
    ChainLoop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldCacheArch {
    X86_64,
    X86_64h,
    Arm64e,
}

impl DyldCacheArch {
    pub fn from_magic(magic: &[u8]) -> Result<Self, DyldCacheError> {
        if magic.len() < 16 {
            return Err(DyldCacheError::BufferTooShort);
        }
        let m = &magic[..16];
        if m == DYLD_MAGIC_X86_64 {
            Ok(Self::X86_64)
        } else if m == DYLD_MAGIC_X86_64H {
            Ok(Self::X86_64h)
        } else if m == DYLD_MAGIC_ARM64E {
            Ok(Self::Arm64e)
        } else {
            Err(DyldCacheError::InvalidMagic)
        }
    }
}

fn r_u32(b: &[u8], off: usize) -> Result<u32, DyldCacheError> {
    let s = b.get(off..off + 4).ok_or(DyldCacheError::BufferTooShort)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u64(b: &[u8], off: usize) -> Result<u64, DyldCacheError> {
    let s = b.get(off..off + 8).ok_or(DyldCacheError::BufferTooShort)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn w_u64(b: &mut [u8], off: usize, v: u64) -> Result<(), DyldCacheError> {
    let s = b.get_mut(off..off + 8).ok_or(DyldCacheError::OutOfBounds)?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Selected fields from `struct dyld_cache_header` (compatible with old and multi-cache layouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheHeader {
    pub arch: DyldCacheArch,
    pub mapping_offset: u32,
    pub mapping_count: u32,
    pub images_offset_old: u32,
    pub images_count_old: u32,
    pub slide_info_offset_unused: u64,
    pub uuid: [u8; 16],
    pub images_text_offset: u64,
    pub images_text_count: u64,
    pub max_slide: u64,
    pub cache_type: u64,
    pub sub_cache_array_offset: u32,
    pub sub_cache_array_count: u32,
    pub images_offset: u32,
    pub images_count: u32,
}

impl DyldCacheHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self, DyldCacheError> {
        if bytes.len() < DYLD_CACHE_MIN_HEADER_SIZE {
            return Err(DyldCacheError::BufferTooShort);
        }
        let arch = DyldCacheArch::from_magic(&bytes[0..16])?;
        let mapping_offset = r_u32(bytes, 0x10)?;
        let mapping_count = r_u32(bytes, 0x14)?;
        let images_offset_old = r_u32(bytes, 0x18)?;
        let images_count_old = r_u32(bytes, 0x1C)?;
        let slide_info_offset_unused = r_u64(bytes, 0x38)?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes[0x58..0x68]);
        let images_text_count = r_u64(bytes, 0x80)?;
        let images_text_offset = r_u64(bytes, 0x88)?;
        let max_slide = r_u64(bytes, 0x110)?;
        let cache_type = r_u64(bytes, 0x118)?;
        if cache_type > DYLD_CACHE_TYPE_MULTI_CACHE {
            return Err(DyldCacheError::InvalidCacheType(cache_type));
        }
        let sub_cache_array_offset = r_u32(bytes, 0x1B0)?;
        let sub_cache_array_count = r_u32(bytes, 0x1B4)?;
        let images_offset = r_u32(bytes, 0x1C0)?;
        let images_count = r_u32(bytes, 0x1C4)?;
        Ok(Self {
            arch,
            mapping_offset,
            mapping_count,
            images_offset_old,
            images_count_old,
            slide_info_offset_unused,
            uuid,
            images_text_offset,
            images_text_count,
            max_slide,
            cache_type,
            sub_cache_array_offset,
            sub_cache_array_count,
            images_offset,
            images_count,
        })
    }

    /// Returns `(offset, count)` for image entries, falling back to `images_offset_old`.
    pub fn effective_images_table(&self) -> (u32, u32) {
        if self.images_count > 0 && self.images_offset > 0 {
            (self.images_offset, self.images_count)
        } else {
            (self.images_offset_old, self.images_count_old)
        }
    }

    pub fn validate_slide(&self, slide: u64) -> Result<(), DyldCacheError> {
        if self.max_slide > 0 && slide > self.max_slide {
            return Err(DyldCacheError::SlideOutOfRange { slide, max_slide: self.max_slide });
        }
        Ok(())
    }
}

/// `struct dyld_cache_mapping_info` (32 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheMappingInfo {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_prot: u32,
    pub init_prot: u32,
}

impl DyldCacheMappingInfo {
    pub fn parse(bytes: &[u8]) -> Result<Self, DyldCacheError> {
        if bytes.len() < DYLD_CACHE_MAPPING_INFO_SIZE {
            return Err(DyldCacheError::BufferTooShort);
        }
        Ok(Self {
            address: r_u64(bytes, 0)?,
            size: r_u64(bytes, 8)?,
            file_offset: r_u64(bytes, 16)?,
            max_prot: r_u32(bytes, 24)?,
            init_prot: r_u32(bytes, 28)?,
        })
    }
}

/// `struct dyld_cache_mapping_and_slide_info` (56 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheMappingAndSlideInfo {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub slide_info_file_offset: u64,
    pub slide_info_file_size: u64,
    pub flags: u64,
    pub max_prot: u32,
    pub init_prot: u32,
}

impl DyldCacheMappingAndSlideInfo {
    pub fn parse(bytes: &[u8]) -> Result<Self, DyldCacheError> {
        if bytes.len() < DYLD_CACHE_MAPPING_AND_SLIDE_INFO_SIZE {
            return Err(DyldCacheError::BufferTooShort);
        }
        Ok(Self {
            address: r_u64(bytes, 0)?,
            size: r_u64(bytes, 8)?,
            file_offset: r_u64(bytes, 16)?,
            slide_info_file_offset: r_u64(bytes, 24)?,
            slide_info_file_size: r_u64(bytes, 32)?,
            flags: r_u64(bytes, 40)?,
            max_prot: r_u32(bytes, 48)?,
            init_prot: r_u32(bytes, 52)?,
        })
    }
}

/// `struct dyld_cache_image_info` (32 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldCacheImageInfo {
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    pub path_file_offset: u32,
    pub pad: u32,
}

impl DyldCacheImageInfo {
    pub fn parse(bytes: &[u8]) -> Result<Self, DyldCacheError> {
        if bytes.len() < DYLD_CACHE_IMAGE_INFO_SIZE {
            return Err(DyldCacheError::BufferTooShort);
        }
        Ok(Self {
            address: r_u64(bytes, 0)?,
            mod_time: r_u64(bytes, 8)?,
            inode: r_u64(bytes, 16)?,
            path_file_offset: r_u32(bytes, 24)?,
            pad: r_u32(bytes, 28)?,
        })
    }

    pub fn resolve_path<'a>(&self, cache: &'a [u8]) -> Result<&'a str, DyldCacheError> {
        let off = self.path_file_offset as usize;
        let tail = cache.get(off..).ok_or(DyldCacheError::OutOfBounds)?;
        let nul = tail.iter().position(|&b| b == 0).ok_or(DyldCacheError::OutOfBounds)?;
        core::str::from_utf8(&tail[..nul]).map_err(|_| DyldCacheError::InvalidUtf8)
    }
}

/// Resolves an unslid cache virtual address to a file offset using mappings.
pub fn va_to_file_offset(mappings: &[DyldCacheMappingInfo], va: u64) -> Result<u64, DyldCacheError> {
    for m in mappings {
        if va >= m.address && va < m.address.saturating_add(m.size) {
            return Ok(m.file_offset + (va - m.address));
        }
    }
    Err(DyldCacheError::AddressNotMapped(va))
}

/// `dyld_cache_slide_info2` metadata descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlideInfoV2 {
    pub version: u32,
    pub page_size: u32,
    pub delta_mask: u64,
    pub value_add: u64,
}

impl SlideInfoV2 {
    pub fn validate(&self) -> Result<(), DyldCacheError> {
        if self.version != 2 {
            return Err(DyldCacheError::UnsupportedSlideVersion(self.version));
        }
        if self.page_size == 0 || !self.page_size.is_power_of_two() {
            return Err(DyldCacheError::InvalidPageSize(self.page_size));
        }
        Ok(())
    }
}

/// `dyld_cache_slide_info3` metadata descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlideInfoV3 {
    pub version: u32,
    pub page_size: u32,
    pub auth_value_add: u64,
}

impl SlideInfoV3 {
    pub fn validate(&self) -> Result<(), DyldCacheError> {
        if self.version != 3 {
            return Err(DyldCacheError::UnsupportedSlideVersion(self.version));
        }
        if self.page_size == 0 || !self.page_size.is_power_of_two() {
            return Err(DyldCacheError::InvalidPageSize(self.page_size));
        }
        Ok(())
    }
}

/// `dyld_cache_slide_info5` metadata descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlideInfoV5 {
    pub version: u32,
    pub page_size: u32,
    pub value_add: u64,
}

impl SlideInfoV5 {
    pub fn validate(&self) -> Result<(), DyldCacheError> {
        if self.version != 5 {
            return Err(DyldCacheError::UnsupportedSlideVersion(self.version));
        }
        if self.page_size == 0 || !self.page_size.is_power_of_two() {
            return Err(DyldCacheError::InvalidPageSize(self.page_size));
        }
        Ok(())
    }
}

/// Simulates in-place pointer rebasing for a `dyld_cache_slide_info2` chain on one page.
pub fn rebase_page_v2(
    page: &mut [u8],
    info: &SlideInfoV2,
    page_start_offset: usize,
    slide: u64,
) -> Result<usize, DyldCacheError> {
    info.validate()?;
    let delta_shift = info.delta_mask.trailing_zeros();
    let value_mask = !info.delta_mask;
    let mut off = page_start_offset;
    let mut count = 0usize;
    let max_steps = page.len() / 4 + 1;

    loop {
        if count >= max_steps {
            return Err(DyldCacheError::ChainLoop);
        }
        let raw = r_u64(page, off)?;
        let delta = ((raw & info.delta_mask) >> delta_shift) as usize;
        let mut value = raw & value_mask;
        if value != 0 {
            value = value.wrapping_add(info.value_add).wrapping_add(slide);
        }
        w_u64(page, off, value)?;
        count += 1;
        if delta == 0 {
            break;
        }
        off = off.checked_add(delta * 4).ok_or(DyldCacheError::OutOfBounds)?;
    }
    Ok(count)
}

/// Simulates in-place plain/authenticated pointer chain rebasing for `slide_info_v3`.
pub fn rebase_page_v3(
    page: &mut [u8],
    info: &SlideInfoV3,
    page_start_offset: usize,
    slide: u64,
) -> Result<Vec<(usize, bool, u64)>, DyldCacheError> {
    info.validate()?;
    let mut off = page_start_offset;
    let mut results = Vec::new();
    let max_steps = page.len() / 8 + 1;

    loop {
        if results.len() >= max_steps {
            return Err(DyldCacheError::ChainLoop);
        }
        let raw = r_u64(page, off)?;
        let is_auth = (raw & (1u64 << 63)) != 0;
        let delta = ((raw >> 51) & 0x7FF) as usize;
        let new_val = if is_auth {
            let offset_from_base = raw & 0xFFFF_FFFF;
            info.auth_value_add.wrapping_add(offset_from_base).wrapping_add(slide)
        } else {
            let target = raw & ((1u64 << 51) - 1);
            target.wrapping_add(slide)
        };
        w_u64(page, off, new_val)?;
        results.push((off, is_auth, new_val));
        if delta == 0 {
            break;
        }
        off = off.checked_add(delta * 8).ok_or(DyldCacheError::OutOfBounds)?;
    }
    Ok(results)
}

/// Helper to read all `image_info` entries referenced by a header.
pub fn read_image_infos(cache: &[u8], hdr: &DyldCacheHeader) -> Result<Vec<DyldCacheImageInfo>, DyldCacheError> {
    let (off, count) = hdr.effective_images_table();
    let mut out = Vec::with_capacity(count as usize);
    let mut cur = off as usize;
    for _ in 0..count {
        let slice = cache.get(cur..cur + DYLD_CACHE_IMAGE_INFO_SIZE).ok_or(DyldCacheError::OutOfBounds)?;
        out.push(DyldCacheImageInfo::parse(slice)?);
        cur += DYLD_CACHE_IMAGE_INFO_SIZE;
    }
    Ok(out)
}

/// Helper to read `mapping_info` entries (uses the first 32B of each entry).
pub fn read_mappings(cache: &[u8], hdr: &DyldCacheHeader) -> Result<Vec<DyldCacheMappingInfo>, DyldCacheError> {
    let mut out = Vec::with_capacity(hdr.mapping_count as usize);
    let mut cur = hdr.mapping_offset as usize;
    for _ in 0..hdr.mapping_count {
        let slice = cache.get(cur..cur + DYLD_CACHE_MAPPING_INFO_SIZE).ok_or(DyldCacheError::OutOfBounds)?;
        out.push(DyldCacheMappingInfo::parse(slice)?);
        cur += DYLD_CACHE_MAPPING_INFO_SIZE;
    }
    Ok(out)
}

pub fn format_uuid_hex(uuid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(32);
    for &b in uuid {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}

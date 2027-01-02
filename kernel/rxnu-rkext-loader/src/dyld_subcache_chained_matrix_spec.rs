#![forbid(unsafe_code)]

//! Apple `dyld` multi-subcache v1 (24 B) / v2 (56 B) catalog router and
//! `DYLD_CHAINED_PTR_*` fixup decode/rebase/bind matrix (reusing `macho_fat_fixups` constants).

use alloc::string::String;
use alloc::vec::Vec;

use crate::macho_fat_fixups::{
    DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_64_OFFSET,
    DYLD_CHAINED_PTR_ARM64E_KERNEL, DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE,
};

pub const DYLD_SUBCACHE_ENTRY_V1_SIZE: usize = 24;
pub const DYLD_SUBCACHE_ENTRY_V2_SIZE: usize = 56;
pub const DYLD_SUBCACHE_FILE_SUFFIX_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubcacheMatrixError {
    BufferTooShort,
    InvalidUtf8,
    SubcacheNotFound(u64),
    SymbolCacheUuidMismatch,
    UnsupportedPointerFormat(u16),
    OutOfBounds,
    ChainLoop,
}

/// `dyld_subcache_entry_v1` (24 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldSubcacheEntryV1 {
    pub uuid: [u8; 16],
    pub cache_vm_offset: u64,
}

impl DyldSubcacheEntryV1 {
    pub fn parse(bytes: &[u8]) -> Result<Self, SubcacheMatrixError> {
        if bytes.len() < DYLD_SUBCACHE_ENTRY_V1_SIZE {
            return Err(SubcacheMatrixError::BufferTooShort);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes[0..16]);
        let cache_vm_offset = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self { uuid, cache_vm_offset })
    }

    pub fn encode(&self) -> [u8; DYLD_SUBCACHE_ENTRY_V1_SIZE] {
        let mut out = [0u8; DYLD_SUBCACHE_ENTRY_V1_SIZE];
        out[0..16].copy_from_slice(&self.uuid);
        out[16..24].copy_from_slice(&self.cache_vm_offset.to_le_bytes());
        out
    }

    pub fn default_suffix(index_1based: usize) -> String {
        alloc::format!(".{}", index_1based)
    }
}

/// `dyld_subcache_entry` v2 (56 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldSubcacheEntryV2 {
    pub uuid: [u8; 16],
    pub cache_vm_offset: u64,
    pub file_suffix: [u8; DYLD_SUBCACHE_FILE_SUFFIX_LEN],
}

impl DyldSubcacheEntryV2 {
    pub fn new(uuid: [u8; 16], cache_vm_offset: u64, suffix: &str) -> Self {
        let mut file_suffix = [0u8; DYLD_SUBCACHE_FILE_SUFFIX_LEN];
        let n = suffix.len().min(DYLD_SUBCACHE_FILE_SUFFIX_LEN - 1);
        file_suffix[..n].copy_from_slice(&suffix.as_bytes()[..n]);
        Self { uuid, cache_vm_offset, file_suffix }
    }

    pub fn suffix_str(&self) -> Result<&str, SubcacheMatrixError> {
        let nul = self
            .file_suffix
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(DYLD_SUBCACHE_FILE_SUFFIX_LEN);
        core::str::from_utf8(&self.file_suffix[..nul]).map_err(|_| SubcacheMatrixError::InvalidUtf8)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, SubcacheMatrixError> {
        if bytes.len() < DYLD_SUBCACHE_ENTRY_V2_SIZE {
            return Err(SubcacheMatrixError::BufferTooShort);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes[0..16]);
        let cache_vm_offset = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let mut file_suffix = [0u8; DYLD_SUBCACHE_FILE_SUFFIX_LEN];
        file_suffix.copy_from_slice(&bytes[24..56]);
        Ok(Self { uuid, cache_vm_offset, file_suffix })
    }

    pub fn encode(&self) -> [u8; DYLD_SUBCACHE_ENTRY_V2_SIZE] {
        let mut out = [0u8; DYLD_SUBCACHE_ENTRY_V2_SIZE];
        out[0..16].copy_from_slice(&self.uuid);
        out[16..24].copy_from_slice(&self.cache_vm_offset.to_le_bytes());
        out[24..56].copy_from_slice(&self.file_suffix);
        out
    }
}

/// Resolved subcache span used by the cross-subcache VM router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubcacheSpan {
    pub index: usize,
    pub suffix: String,
    pub uuid: [u8; 16],
    pub vm_offset: u64,
    pub vm_size: u64,
}

/// Multi-subcache catalog with `.symbols` UUID validation and VM routing.
#[derive(Debug, Clone, Default)]
pub struct DyldSubcacheCatalog {
    pub base_vm_addr: u64,
    pub symbols_uuid: Option<[u8; 16]>,
    pub spans: Vec<SubcacheSpan>,
}

impl DyldSubcacheCatalog {
    pub fn new(base_vm_addr: u64, symbols_uuid: Option<[u8; 16]>) -> Self {
        Self { base_vm_addr, symbols_uuid, spans: Vec::new() }
    }

    pub fn add_span(&mut self, span: SubcacheSpan) {
        self.spans.push(span);
    }

    /// Validates that a loaded `.symbols` cache UUID matches the primary cache header.
    pub fn verify_symbols_uuid(&self, loaded_uuid: &[u8; 16]) -> Result<(), SubcacheMatrixError> {
        match self.symbols_uuid {
            Some(expected) if expected == *loaded_uuid => Ok(()),
            _ => Err(SubcacheMatrixError::SymbolCacheUuidMismatch),
        }
    }

    /// Routes an unslid VM address to `(subcache_index, offset_within_subcache)`.
    pub fn route_vm_addr(&self, vm_addr: u64) -> Result<(usize, u64), SubcacheMatrixError> {
        let rel = vm_addr
            .checked_sub(self.base_vm_addr)
            .ok_or(SubcacheMatrixError::SubcacheNotFound(vm_addr))?;
        for s in &self.spans {
            if rel >= s.vm_offset && rel < s.vm_offset.saturating_add(s.vm_size) {
                return Ok((s.index, rel - s.vm_offset));
            }
        }
        Err(SubcacheMatrixError::SubcacheNotFound(vm_addr))
    }
}

/// Unified decoded slot across Apple `DYLD_CHAINED_PTR_*` formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainedMatrixFixup {
    Rebase64 { target: u64, high8: u8, next: u16 },
    Bind64 { ordinal: u32, addend: u8, next: u16 },
    KernelCacheRebase { target: u64, cache_level: u8, diversity: u16, addr_div: bool, key: u8, auth: bool, next: u16 },
    X86KernelCacheRebase { target: u64, cache_level: u8, next: u16 },
}

impl ChainedMatrixFixup {
    pub fn next_stride_count(self) -> u16 {
        match self {
            Self::Rebase64 { next, .. }
            | Self::Bind64 { next, .. }
            | Self::KernelCacheRebase { next, .. }
            | Self::X86KernelCacheRebase { next, .. } => next,
        }
    }
}

/// Returns the byte stride per `next` step for a `DYLD_CHAINED_PTR_*` format.
pub const fn matrix_stride_bytes(pointer_format: u16) -> Option<usize> {
    match pointer_format {
        DYLD_CHAINED_PTR_64
        | DYLD_CHAINED_PTR_64_OFFSET
        | DYLD_CHAINED_PTR_ARM64E_KERNEL
        | DYLD_CHAINED_PTR_64_KERNEL_CACHE => Some(4),
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Some(1),
        _ => None,
    }
}

/// Decodes one 64-bit chained fixup slot for the supported matrix formats.
pub fn decode_chained_matrix_slot(pointer_format: u16, raw: u64) -> Result<ChainedMatrixFixup, SubcacheMatrixError> {
    match pointer_format {
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => {
            let is_bind = (raw >> 63) != 0;
            let next = ((raw >> 51) & 0xFFF) as u16;
            if is_bind {
                let ordinal = (raw & 0xFF_FFFF) as u32;
                let addend = ((raw >> 24) & 0xFF) as u8;
                Ok(ChainedMatrixFixup::Bind64 { ordinal, addend, next })
            } else {
                let target = raw & 0x000F_FFFF_FFFF;
                let high8 = ((raw >> 36) & 0xFF) as u8;
                Ok(ChainedMatrixFixup::Rebase64 { target, high8, next })
            }
        }
        DYLD_CHAINED_PTR_64_KERNEL_CACHE | DYLD_CHAINED_PTR_ARM64E_KERNEL => {
            let target = raw & 0x3FFF_FFFF;
            let cache_level = ((raw >> 30) & 0x3) as u8;
            let diversity = ((raw >> 32) & 0xFFFF) as u16;
            let addr_div = ((raw >> 48) & 1) != 0;
            let key = ((raw >> 49) & 0x3) as u8;
            let next = ((raw >> 51) & 0xFFF) as u16;
            let auth = (raw >> 63) != 0;
            Ok(ChainedMatrixFixup::KernelCacheRebase {
                target,
                cache_level,
                diversity,
                addr_div,
                key,
                auth,
                next,
            })
        }
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => {
            let target = raw & 0x3FFF_FFFF;
            let cache_level = ((raw >> 30) & 0x3) as u8;
            let next = ((raw >> 51) & 0xFFF) as u16;
            Ok(ChainedMatrixFixup::X86KernelCacheRebase { target, cache_level, next })
        }
        _ => Err(SubcacheMatrixError::UnsupportedPointerFormat(pointer_format)),
    }
}

/// Walks and applies chained rebase fixups in-place on a mutable byte slice.
pub fn apply_chained_matrix_rebases(
    buf: &mut [u8],
    start_offset: usize,
    pointer_format: u16,
    base_address: u64,
    slide: u64,
) -> Result<usize, SubcacheMatrixError> {
    let stride = matrix_stride_bytes(pointer_format)
        .ok_or(SubcacheMatrixError::UnsupportedPointerFormat(pointer_format))?;
    let mut off = start_offset;
    let mut count = 0usize;
    let max_steps = buf.len() / stride + 1;

    loop {
        if count >= max_steps {
            return Err(SubcacheMatrixError::ChainLoop);
        }
        let slot = buf.get(off..off + 8).ok_or(SubcacheMatrixError::OutOfBounds)?;
        let raw = u64::from_le_bytes([
            slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
        ]);
        let decoded = decode_chained_matrix_slot(pointer_format, raw)?;
        let patched = match decoded {
            ChainedMatrixFixup::Rebase64 { target, high8, .. } => {
                let base_val = if pointer_format == DYLD_CHAINED_PTR_64_OFFSET {
                    base_address.wrapping_add(target)
                } else {
                    target
                };
                ((high8 as u64) << 56) | base_val.wrapping_add(slide)
            }
            ChainedMatrixFixup::KernelCacheRebase { target, .. }
            | ChainedMatrixFixup::X86KernelCacheRebase { target, .. } => {
                base_address.wrapping_add(target).wrapping_add(slide)
            }
            ChainedMatrixFixup::Bind64 { .. } => raw,
        };
        let out_slot = buf.get_mut(off..off + 8).ok_or(SubcacheMatrixError::OutOfBounds)?;
        out_slot.copy_from_slice(&patched.to_le_bytes());
        count += 1;
        let next = decoded.next_stride_count();
        if next == 0 {
            break;
        }
        off = off.checked_add((next as usize) * stride).ok_or(SubcacheMatrixError::OutOfBounds)?;
    }
    Ok(count)
}

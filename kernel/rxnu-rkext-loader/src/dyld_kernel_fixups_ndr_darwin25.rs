#![forbid(unsafe_code)]

//! Darwin 25 `osfmk/mach/{dyld_kernel,dyld_kernel_fixups,ndr}.h` specification module:
//! BootKC / AuxKC image metadata, 4 KiB page-in chained-pointer fixup walker,
//! classic 64-bit threaded rebase unpacker, and MIG 8-byte `NDR_record_t` codec.

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// `osfmk/mach/dyld_kernel.h` constants & wire layouts (xnu-12377.121.6)
// ---------------------------------------------------------------------------

pub const DYLD_KERNEL_IMAGE_INFO_WIRE_SIZE: usize = 40;
pub const DYLD_KERNEL_PROCESS_INFO_WIRE_SIZE: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsObjId {
    pub fid_objno: u32,
    pub fid_generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsId {
    pub val: [i32; 2],
}

/// Mirror of `struct dyld_kernel_image_info` (`osfmk/mach/dyld_kernel.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldKernelImageInfo {
    pub uuid: [u8; 16],
    pub fsobjid: FsObjId,
    pub fsid: FsId,
    pub load_addr: u64,
}

impl DyldKernelImageInfo {
    pub fn encode_le(&self) -> [u8; DYLD_KERNEL_IMAGE_INFO_WIRE_SIZE] {
        let mut out = [0u8; DYLD_KERNEL_IMAGE_INFO_WIRE_SIZE];
        out[0..16].copy_from_slice(&self.uuid);
        out[16..20].copy_from_slice(&self.fsobjid.fid_objno.to_le_bytes());
        out[20..24].copy_from_slice(&self.fsobjid.fid_generation.to_le_bytes());
        out[24..28].copy_from_slice(&self.fsid.val[0].to_le_bytes());
        out[28..32].copy_from_slice(&self.fsid.val[1].to_le_bytes());
        out[32..40].copy_from_slice(&self.load_addr.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, DyldKernelFixupError> {
        if buf.len() < DYLD_KERNEL_IMAGE_INFO_WIRE_SIZE {
            return Err(DyldKernelFixupError::BufferTooShort);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[0..16]);
        Ok(Self {
            uuid,
            fsobjid: FsObjId {
                fid_objno: read_u32_le_slice(buf, 16)?,
                fid_generation: read_u32_le_slice(buf, 20)?,
            },
            fsid: FsId {
                val: [
                    read_u32_le_slice(buf, 24)? as i32,
                    read_u32_le_slice(buf, 28)? as i32,
                ],
            },
            load_addr: read_u64_le_slice(buf, 32)?,
        })
    }
}

/// Mirror of `struct dyld_kernel_process_info` (`osfmk/mach/dyld_kernel.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldKernelProcessInfo {
    pub cache_image_info: DyldKernelImageInfo,
    pub timestamp: u64,
    pub image_count: u32,
    pub initial_image_count: u32,
    pub dyld_state: u8,
    pub no_cache: bool,
    pub private_cache: bool,
}

impl DyldKernelProcessInfo {
    pub fn encode_le(&self) -> [u8; DYLD_KERNEL_PROCESS_INFO_WIRE_SIZE] {
        let mut out = [0u8; DYLD_KERNEL_PROCESS_INFO_WIRE_SIZE];
        out[0..40].copy_from_slice(&self.cache_image_info.encode_le());
        out[40..48].copy_from_slice(&self.timestamp.to_le_bytes());
        out[48..52].copy_from_slice(&self.image_count.to_le_bytes());
        out[52..56].copy_from_slice(&self.initial_image_count.to_le_bytes());
        out[56] = self.dyld_state;
        out[60..64].copy_from_slice(&(self.no_cache as i32).to_le_bytes());
        out[64..68].copy_from_slice(&(self.private_cache as i32).to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, DyldKernelFixupError> {
        if buf.len() < DYLD_KERNEL_PROCESS_INFO_WIRE_SIZE {
            return Err(DyldKernelFixupError::BufferTooShort);
        }
        Ok(Self {
            cache_image_info: DyldKernelImageInfo::decode_le(&buf[0..40])?,
            timestamp: read_u64_le_slice(buf, 40)?,
            image_count: read_u32_le_slice(buf, 48)?,
            initial_image_count: read_u32_le_slice(buf, 52)?,
            dyld_state: buf[56],
            no_cache: read_u32_le_slice(buf, 60)? != 0,
            private_cache: read_u32_le_slice(buf, 64)? != 0,
        })
    }
}

/// Introspection list for BootKC / AuxKC kernel images.
#[derive(Debug, Clone)]
pub struct DyldKernelImageList {
    process_info: DyldKernelProcessInfo,
    images: Vec<DyldKernelImageInfo>,
}

impl DyldKernelImageList {
    pub fn new(cache_image_info: DyldKernelImageInfo, dyld_state: u8) -> Self {
        Self {
            process_info: DyldKernelProcessInfo {
                cache_image_info,
                timestamp: 0,
                image_count: 0,
                initial_image_count: 0,
                dyld_state,
                no_cache: false,
                private_cache: false,
            },
            images: Vec::new(),
        }
    }

    pub fn push(&mut self, img: DyldKernelImageInfo, timestamp: u64, is_initial: bool) {
        self.images.push(img);
        self.process_info.image_count = self.images.len() as u32;
        if is_initial {
            self.process_info.initial_image_count = self.process_info.initial_image_count.saturating_add(1);
        }
        self.process_info.timestamp = timestamp;
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.images.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.images.is_empty()
    }

    #[inline]
    pub fn process_info(&self) -> &DyldKernelProcessInfo {
        &self.process_info
    }

    #[inline]
    pub fn images(&self) -> &[DyldKernelImageInfo] {
        &self.images
    }

    pub fn find_by_uuid(&self, uuid: &[u8; 16]) -> Option<&DyldKernelImageInfo> {
        self.images.iter().find(|img| &img.uuid == uuid)
    }

    pub fn find_by_load_addr(&self, addr: u64) -> Option<&DyldKernelImageInfo> {
        self.images.iter().find(|img| img.load_addr == addr)
    }
}

// ---------------------------------------------------------------------------
// `osfmk/mach/dyld_kernel_fixups.h` & `mach-o/fixup-chains.h`
// ---------------------------------------------------------------------------

pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;

pub const KC_KIND_PRIMARY: usize = 0;
pub const KC_KIND_PAGEABLE: usize = 1;
pub const KC_KIND_AUX: usize = 2;
pub const KC_NUM_KINDS: usize = 4;

pub const PAGE_IN_LINKING_PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldKernelFixupError {
    BufferTooShort,
    UnsupportedPointerFormat(u16),
    InvalidCacheLevel(u8),
    UnexpectedAuthFixup,
    MultiStartUnsupported,
    OutOfBounds,
    ChainLoop,
    InvalidPageSize(usize),
}

/// Unpacked `struct dyld_chained_ptr_64_kernel_cache_rebase` (64 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedPtr64KernelCacheRebase {
    pub target: u64,     // bits 0..=29 (30 bits)
    pub cache_level: u8, // bits 30..=31 (2 bits)
    pub diversity: u16,  // bits 32..=47 (16 bits)
    pub addr_div: bool,  // bit 48 (1 bit)
    pub key: u8,         // bits 49..=50 (2 bits: 0=IA,1=IB,2=DA,3=DB)
    pub next: u16,       // bits 51..=62 (12 bits)
    pub is_auth: bool,   // bit 63 (1 bit)
}

impl ChainedPtr64KernelCacheRebase {
    pub const fn unpack(raw: u64) -> Self {
        Self {
            target: raw & 0x3FFF_FFFF,
            cache_level: ((raw >> 30) & 0x3) as u8,
            diversity: ((raw >> 32) & 0xFFFF) as u16,
            addr_div: ((raw >> 48) & 0x1) != 0,
            key: ((raw >> 49) & 0x3) as u8,
            next: ((raw >> 51) & 0xFFF) as u16,
            is_auth: (raw >> 63) != 0,
        }
    }

    pub const fn pack(self) -> u64 {
        (self.target & 0x3FFF_FFFF)
            | (((self.cache_level & 0x3) as u64) << 30)
            | ((self.diversity as u64) << 32)
            | ((self.addr_div as u64) << 48)
            | (((self.key & 0x3) as u64) << 49)
            | (((self.next & 0xFFF) as u64) << 51)
            | ((self.is_auth as u64) << 63)
    }

    pub const fn key_name(self) -> &'static str {
        match self.key & 0x3 {
            0 => "IA",
            1 => "IB",
            2 => "DA",
            _ => "DB",
        }
    }
}

/// Returns chain step stride in bytes for kernel-cache pointer formats.
pub const fn kernel_cache_ptr_stride(pointer_format: u16) -> Result<usize, DyldKernelFixupError> {
    match pointer_format {
        DYLD_CHAINED_PTR_64_KERNEL_CACHE => Ok(4),
        DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE => Ok(1),
        other => Err(DyldKernelFixupError::UnsupportedPointerFormat(other)),
    }
}

/// Applies chained fixups within a single page (e.g. 4 KiB BootKC/AuxKC page-in buffer).
/// Returns the number of pointer slots rewritten.
pub fn apply_page_in_chain_fixups(
    page: &mut [u8],
    page_start_offset: u16,
    pointer_format: u16,
    base_pointers: &[u64; KC_NUM_KINDS],
    allow_auth: bool,
) -> Result<usize, DyldKernelFixupError> {
    if page_start_offset == DYLD_CHAINED_PTR_START_NONE {
        return Ok(0);
    }
    if (page_start_offset & DYLD_CHAINED_PTR_START_MULTI) != 0 {
        return Err(DyldKernelFixupError::MultiStartUnsupported);
    }
    let stride = kernel_cache_ptr_stride(pointer_format)?;
    let mut offset = page_start_offset as usize;
    let mut count = 0usize;
    let max_steps = (page.len() / 8).saturating_add(1);

    loop {
        if count >= max_steps {
            return Err(DyldKernelFixupError::ChainLoop);
        }
        let end = offset.checked_add(8).ok_or(DyldKernelFixupError::OutOfBounds)?;
        let slot = page.get(offset..end).ok_or(DyldKernelFixupError::OutOfBounds)?;
        let raw = u64::from_le_bytes([
            slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
        ]);
        let fixup = ChainedPtr64KernelCacheRebase::unpack(raw);
        let base = base_pointers
            .get(fixup.cache_level as usize)
            .copied()
            .unwrap_or(0);
        if base == 0 {
            return Err(DyldKernelFixupError::InvalidCacheLevel(fixup.cache_level));
        }
        if fixup.is_auth && !allow_auth {
            return Err(DyldKernelFixupError::UnexpectedAuthFixup);
        }
        let slid = base.wrapping_add(fixup.target);
        page[offset..end].copy_from_slice(&slid.to_le_bytes());
        count += 1;

        if fixup.next == 0 {
            break;
        }
        let delta = (fixup.next as usize)
            .checked_mul(stride)
            .ok_or(DyldKernelFixupError::OutOfBounds)?;
        offset = offset.checked_add(delta).ok_or(DyldKernelFixupError::OutOfBounds)?;
    }

    Ok(count)
}

/// Applies chained fixups across all pages of a segment buffer.
pub fn apply_segment_page_in_fixups(
    seg_data: &mut [u8],
    page_size: usize,
    pointer_format: u16,
    page_starts: &[u16],
    base_pointers: &[u64; KC_NUM_KINDS],
    allow_auth: bool,
) -> Result<usize, DyldKernelFixupError> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(DyldKernelFixupError::InvalidPageSize(page_size));
    }
    let mut total = 0usize;
    for (idx, &start_off) in page_starts.iter().enumerate() {
        if start_off == DYLD_CHAINED_PTR_START_NONE {
            continue;
        }
        let pg_start = idx.checked_mul(page_size).ok_or(DyldKernelFixupError::OutOfBounds)?;
        let pg_end = pg_start
            .checked_add(page_size)
            .ok_or(DyldKernelFixupError::OutOfBounds)?;
        let page = seg_data
            .get_mut(pg_start..pg_end)
            .ok_or(DyldKernelFixupError::OutOfBounds)?;
        total += apply_page_in_chain_fixups(page, start_off, pointer_format, base_pointers, allow_auth)?;
    }
    Ok(total)
}

/// Unpacked traditional 64-bit threaded rebase entry (`rebase_chain` in `dyld_kernel_fixups.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadedRebaseEntry {
    pub is_authenticated: bool,
    pub is_rebase: bool,
    pub delta: u16,
    pub diversity: u16,
    pub has_address_diversity: bool,
    pub key: u8,
    pub raw_value: u64,
}

impl ThreadedRebaseEntry {
    pub const fn unpack(value: u64) -> Self {
        let is_authenticated = (value & (1u64 << 63)) != 0;
        let is_rebase = (value & (1u64 << 62)) == 0;
        let cleared = value & !(1u64 << 62);
        let delta = ((cleared & 0x3FF8_0000_0000_0000) >> 51) as u16;
        Self {
            is_authenticated,
            is_rebase,
            delta,
            diversity: (value >> 32) as u16,
            has_address_diversity: (value & (1u64 << 48)) != 0,
            key: ((value >> 49) & 0x3) as u8,
            raw_value: value,
        }
    }

    pub const fn resolve_unauth_rebase(self, slide: u64) -> u64 {
        let top8 = self.raw_value & 0x0007_F800_0000_0000;
        let bottom43 = self.raw_value & 0x0000_07FF_FFFF_FFFF;
        let sign_ext = (((bottom43 << 21) as i64) >> 21) as u64;
        let target = (top8 << 13) | (sign_ext & 0x00FF_FFFF_FFFF_FFFF);
        target.wrapping_add(slide)
    }

    pub const fn resolve_auth_rebase(self, base_addr: u64, slide: u64) -> u64 {
        (self.raw_value & 0xFFFF_FFFF)
            .wrapping_add(slide)
            .wrapping_add(base_addr)
    }
}

// ---------------------------------------------------------------------------
// `osfmk/mach/ndr.h` — 8-byte `NDR_record_t` codec & endianness converter
// ---------------------------------------------------------------------------

pub const NDR_PROTOCOL_2_0: u8 = 0;

pub const NDR_INT_BIG_ENDIAN: u8 = 0;
pub const NDR_INT_LITTLE_ENDIAN: u8 = 1;

pub const NDR_FLOAT_IEEE: u8 = 0;
pub const NDR_FLOAT_VAX: u8 = 1;
pub const NDR_FLOAT_CRAY: u8 = 2;
pub const NDR_FLOAT_IBM: u8 = 3;

pub const NDR_CHAR_ASCII: u8 = 0;
pub const NDR_CHAR_EBCDIC: u8 = 1;

pub const NDR_RECORD_WIRE_SIZE: usize = 8;

/// Mirror of `NDR_record_t` (`osfmk/mach/ndr.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdrRecordWire {
    pub mig_vers: u8,
    pub if_vers: u8,
    pub reserved1: u8,
    pub mig_encoding: u8,
    pub int_rep: u8,
    pub char_rep: u8,
    pub float_rep: u8,
    pub reserved2: u8,
}

/// Native x86_64 `NDR_record` constant (little-endian, ASCII, IEEE float).
pub const NDR_RECORD_X86_64_NATIVE: NdrRecordWire = NdrRecordWire {
    mig_vers: NDR_PROTOCOL_2_0,
    if_vers: NDR_PROTOCOL_2_0,
    reserved1: 0,
    mig_encoding: NDR_PROTOCOL_2_0,
    int_rep: NDR_INT_LITTLE_ENDIAN,
    char_rep: NDR_CHAR_ASCII,
    float_rep: NDR_FLOAT_IEEE,
    reserved2: 0,
};

impl NdrRecordWire {
    pub const fn encode(self) -> [u8; NDR_RECORD_WIRE_SIZE] {
        [
            self.mig_vers,
            self.if_vers,
            self.reserved1,
            self.mig_encoding,
            self.int_rep,
            self.char_rep,
            self.float_rep,
            self.reserved2,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DyldKernelFixupError> {
        if bytes.len() < NDR_RECORD_WIRE_SIZE {
            return Err(DyldKernelFixupError::BufferTooShort);
        }
        Ok(Self {
            mig_vers: bytes[0],
            if_vers: bytes[1],
            reserved1: bytes[2],
            mig_encoding: bytes[3],
            int_rep: bytes[4],
            char_rep: bytes[5],
            float_rep: bytes[6],
            reserved2: bytes[7],
        })
    }

    #[inline]
    pub const fn is_big_endian(self) -> bool {
        self.int_rep == NDR_INT_BIG_ENDIAN
    }

    #[inline]
    pub const fn is_little_endian(self) -> bool {
        self.int_rep == NDR_INT_LITTLE_ENDIAN
    }

    #[inline]
    pub const fn needs_swap_for_native_le(self) -> bool {
        self.int_rep != NDR_INT_LITTLE_ENDIAN
    }

    #[inline]
    pub const fn normalize_u16(self, v: u16) -> u16 {
        if self.needs_swap_for_native_le() { v.swap_bytes() } else { v }
    }

    #[inline]
    pub const fn normalize_u32(self, v: u32) -> u32 {
        if self.needs_swap_for_native_le() { v.swap_bytes() } else { v }
    }

    #[inline]
    pub const fn normalize_u64(self, v: u64) -> u64 {
        if self.needs_swap_for_native_le() { v.swap_bytes() } else { v }
    }

    #[inline]
    pub const fn normalize_i32(self, v: i32) -> i32 {
        if self.needs_swap_for_native_le() { v.swap_bytes() } else { v }
    }

    pub fn read_u16(self, bytes: &[u8]) -> Result<u16, DyldKernelFixupError> {
        let s = bytes.get(0..2).ok_or(DyldKernelFixupError::BufferTooShort)?;
        let raw = u16::from_ne_bytes([s[0], s[1]]);
        Ok(self.normalize_u16(raw))
    }

    pub fn read_u32(self, bytes: &[u8]) -> Result<u32, DyldKernelFixupError> {
        let s = bytes.get(0..4).ok_or(DyldKernelFixupError::BufferTooShort)?;
        let raw = u32::from_ne_bytes([s[0], s[1], s[2], s[3]]);
        Ok(self.normalize_u32(raw))
    }

    pub fn read_u64(self, bytes: &[u8]) -> Result<u64, DyldKernelFixupError> {
        let s = bytes.get(0..8).ok_or(DyldKernelFixupError::BufferTooShort)?;
        let raw = u64::from_ne_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        Ok(self.normalize_u64(raw))
    }
}

fn read_u32_le_slice(buf: &[u8], off: usize) -> Result<u32, DyldKernelFixupError> {
    let s = buf.get(off..off + 4).ok_or(DyldKernelFixupError::BufferTooShort)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le_slice(buf: &[u8], off: usize) -> Result<u64, DyldKernelFixupError> {
    let s = buf.get(off..off + 8).ok_or(DyldKernelFixupError::BufferTooShort)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

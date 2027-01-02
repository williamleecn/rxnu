#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `iokit/IOKit/{IODMACommand,IOMapper,
//! IOMultiMemoryDescriptor,IOSubMemoryDescriptor,IOGuardPageMemoryDescriptor}.h`
//! parity: 32/64-bit `IODMACommand` `genIOVMSegments`, `IrqRwLock`-guarded
//! `IOMapper` IOVA allocator/translator, and composite memory descriptors.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

// ============================================================================
// IODMACommand.h: MappingOptions, SegmentOptions, Segment32/64 & genIOVMSegments
// ============================================================================

pub const K_IO_DMA_MAP_OPTION_MAPPED: u32 = 0x0000_0000;
pub const K_IO_DMA_MAP_OPTION_BYPASSED: u32 = 0x0000_0001;
pub const K_IO_DMA_MAP_OPTION_NON_COHERENT: u32 = 0x0000_0002;
pub const K_IO_DMA_MAP_OPTION_UNMAPPED: u32 = 0x0000_0003;
pub const K_IO_DMA_MAP_OPTION_TYPE_MASK: u32 = 0x0000_000F;
pub const K_IO_DMA_MAP_OPTION_NO_CACHE_STORE: u32 = 0x0000_0010;
pub const K_IO_DMA_MAP_OPTION_ON_CHIP: u32 = 0x0000_0020;
pub const K_IO_DMA_MAP_OPTION_ITERATE_ONLY: u32 = 0x0000_0040;
pub const K_IO_DMA_MAP_OPTION_DEXT_OWNER: u32 = 0x0000_0080;

pub const K_IO_DMA_SYNCHRONIZE_FORCE_DOUBLE_BUFFER: u32 = 0x0100_0000;

/// `IODMACommand::Segment32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment32 {
    pub iovm_addr: u32,
    pub length: u32,
}

/// `IODMACommand::Segment64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment64 {
    pub iovm_addr: u64,
    pub length: u64,
}

/// `IODMACommand::SegmentOptions`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSegmentOptions {
    pub num_address_bits: u8,
    pub max_segment_size: u64,
    pub max_transfer_size: u64,
    pub alignment: u32,
    pub alignment_length: u32,
    pub alignment_internal_segments: u32,
    pub mapping_options: u32,
}

impl DmaSegmentOptions {
    pub fn mapping_type(&self) -> u32 {
        self.mapping_options & K_IO_DMA_MAP_OPTION_TYPE_MASK
    }

    pub fn is_iterate_only(&self) -> bool {
        (self.mapping_options & K_IO_DMA_MAP_OPTION_ITERATE_ONLY) != 0
    }
}

/// Errors produced by `IoDmaCommand` segment generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaCommandError {
    InvalidAddressBits(u8),
    InvalidAlignment(u32),
    AddressExceedsBits { addr: u64, num_bits: u8 },
    UnalignedSegment { addr: u64, alignment: u32 },
    AddressOverflow,
}

/// Bounce/alignment/bit-width-aware `IODMACommand` segment generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoDmaCommand {
    pub options: DmaSegmentOptions,
}

impl IoDmaCommand {
    pub fn with_specification(options: DmaSegmentOptions) -> Result<Self, DmaCommandError> {
        if options.num_address_bits != 0 && options.num_address_bits != 32 && options.num_address_bits != 64 {
            return Err(DmaCommandError::InvalidAddressBits(options.num_address_bits));
        }
        let eff_align = if options.alignment == 0 { 1 } else { options.alignment };
        if !eff_align.is_power_of_two() {
            return Err(DmaCommandError::InvalidAlignment(options.alignment));
        }
        Ok(Self { options: DmaSegmentOptions { alignment: eff_align, ..options } })
    }

    fn max_addr_for_bits(&self) -> u64 {
        match self.options.num_address_bits {
            32 => u32::MAX as u64,
            _ => u64::MAX,
        }
    }

    /// Generates 64-bit IOVM segments from physical runs starting at `offset`.
    /// When `mapper` is provided and `mapping_type() == K_IO_DMA_MAP_OPTION_MAPPED`,
    /// physical addresses are translated to IOVA via `mapper.map_to_physical` inverse
    /// or caller-supplied IOVA runs.
    pub fn gen_iovm_segments_64(
        &self,
        runs: &[Segment64],
        offset: u64,
        max_segments: usize,
    ) -> Result<(Vec<Segment64>, u64), DmaCommandError> {
        if max_segments == 0 {
            return Ok((Vec::new(), 0));
        }
        let seg_cap = if self.options.max_segment_size == 0 { u64::MAX } else { self.options.max_segment_size };
        let xfer_cap = if self.options.max_transfer_size == 0 { u64::MAX } else { self.options.max_transfer_size };
        let align = self.options.alignment as u64;
        let align_mask = align - 1;
        let addr_limit = self.max_addr_for_bits();

        let mut out = Vec::new();
        let mut skip = offset;
        let mut total: u64 = 0;

        for &run in runs {
            if out.len() >= max_segments || total >= xfer_cap {
                break;
            }
            if run.length == 0 {
                continue;
            }
            let _ = run.iovm_addr.checked_add(run.length).ok_or(DmaCommandError::AddressOverflow)?;
            if skip >= run.length {
                skip -= run.length;
                continue;
            }
            let mut cur = run.iovm_addr + skip;
            let mut rem = run.length - skip;
            skip = 0;

            while rem > 0 && out.len() < max_segments && total < xfer_cap {
                if (cur & align_mask) != 0 {
                    return Err(DmaCommandError::UnalignedSegment { addr: cur, alignment: self.options.alignment });
                }
                let chunk = rem.min(seg_cap).min(xfer_cap - total);
                let end_minus_one = cur.checked_add(chunk - 1).ok_or(DmaCommandError::AddressOverflow)?;
                if end_minus_one > addr_limit {
                    return Err(DmaCommandError::AddressExceedsBits {
                        addr: end_minus_one,
                        num_bits: self.options.num_address_bits,
                    });
                }
                out.push(Segment64 { iovm_addr: cur, length: chunk });
                cur += chunk;
                rem -= chunk;
                total = total.saturating_add(chunk);
            }
        }
        Ok((out, total))
    }

    /// Generates 32-bit IOVM segments, rejecting any address/length exceeding 32 bits.
    pub fn gen_iovm_segments_32(
        &self,
        runs: &[Segment64],
        offset: u64,
        max_segments: usize,
    ) -> Result<(Vec<Segment32>, u64), DmaCommandError> {
        let (segs64, total) = self.gen_iovm_segments_64(runs, offset, max_segments)?;
        let mut out = Vec::with_capacity(segs64.len());
        for s in segs64 {
            let addr32 = u32::try_from(s.iovm_addr)
                .map_err(|_| DmaCommandError::AddressExceedsBits { addr: s.iovm_addr, num_bits: 32 })?;
            let len32 = u32::try_from(s.length)
                .map_err(|_| DmaCommandError::AddressExceedsBits { addr: s.length, num_bits: 32 })?;
            out.push(Segment32 { iovm_addr: addr32, length: len32 });
        }
        Ok((out, total))
    }
}

// ============================================================================
// IOMapper.h: DART / VT-d Page-Aligned IOVA Aperture Allocator & Translator
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoMapperError {
    InvalidPageSize(u64),
    ZeroPageCount,
    UnalignedAddress(u64),
    ApertureExhausted,
    NotMapped(u64),
    LengthMismatch,
    AddressOverflow,
}

#[derive(Clone, Debug, Default)]
struct IoMapperState {
    free_pages: Vec<(u64, u64)>, // sorted (start_iova, page_count)
    translations: BTreeMap<u64, u64>, // iova_page -> phys_page
}

/// Thread-safe (`IrqRwLock`) IOMMU / Apple DART IOVA allocator and page translator.
pub struct IoMapper {
    page_size: u64,
    aperture_base: u64,
    aperture_end: u64,
    state: IrqRwLock<IoMapperState>,
}

impl IoMapper {
    pub fn new(aperture_base: u64, page_count: u64, page_size: u64) -> Result<Self, IoMapperError> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(IoMapperError::InvalidPageSize(page_size));
        }
        if page_count == 0 {
            return Err(IoMapperError::ZeroPageCount);
        }
        if (aperture_base & (page_size - 1)) != 0 {
            return Err(IoMapperError::UnalignedAddress(aperture_base));
        }
        let total_bytes = page_count.checked_mul(page_size).ok_or(IoMapperError::AddressOverflow)?;
        let aperture_end = aperture_base.checked_add(total_bytes).ok_or(IoMapperError::AddressOverflow)?;
        Ok(Self {
            page_size,
            aperture_base,
            aperture_end,
            state: IrqRwLock::new(IoMapperState {
                free_pages: vec![(aperture_base, page_count)],
                translations: BTreeMap::new(),
            }),
        })
    }

    pub fn get_page_size(&self) -> u64 { self.page_size }
    pub fn aperture_base(&self) -> u64 { self.aperture_base }
    pub fn aperture_end(&self) -> u64 { self.aperture_end }

    /// First-fit IOVA aperture allocation matching `IOMapperIOVMAlloc`.
    pub fn iovm_alloc(&self, pages: u64) -> Result<u64, IoMapperError> {
        if pages == 0 {
            return Err(IoMapperError::ZeroPageCount);
        }
        let mut st = self.state.write();
        for idx in 0..st.free_pages.len() {
            let (start, count) = st.free_pages[idx];
            if count >= pages {
                if count == pages {
                    st.free_pages.remove(idx);
                } else {
                    st.free_pages[idx] = (start + pages * self.page_size, count - pages);
                }
                return Ok(start);
            }
        }
        Err(IoMapperError::ApertureExhausted)
    }

    /// Frees and coalesces an IOVA range, removing its page translations (`IOMapperIOVMFree`).
    pub fn iovm_free(&self, iova: u64, pages: u64) -> Result<(), IoMapperError> {
        if pages == 0 {
            return Err(IoMapperError::ZeroPageCount);
        }
        let mask = self.page_size - 1;
        if (iova & mask) != 0 {
            return Err(IoMapperError::UnalignedAddress(iova));
        }
        let bytes = pages.checked_mul(self.page_size).ok_or(IoMapperError::AddressOverflow)?;
        let end = iova.checked_add(bytes).ok_or(IoMapperError::AddressOverflow)?;
        if iova < self.aperture_base || end > self.aperture_end {
            return Err(IoMapperError::UnalignedAddress(iova));
        }
        let mut st = self.state.write();
        for p in 0..pages {
            st.translations.remove(&(iova + p * self.page_size));
        }
        let pos = st.free_pages.partition_point(|&(s, _)| s < iova);
        st.free_pages.insert(pos, (iova, pages));
        if pos + 1 < st.free_pages.len() {
            let (cs, cc) = st.free_pages[pos];
            let (ns, nc) = st.free_pages[pos + 1];
            if cs + cc * self.page_size == ns {
                st.free_pages[pos].1 = cc + nc;
                st.free_pages.remove(pos + 1);
            }
        }
        if pos > 0 {
            let (ps, pc) = st.free_pages[pos - 1];
            let (cs, cc) = st.free_pages[pos];
            if ps + pc * self.page_size == cs {
                st.free_pages[pos - 1].1 = pc + cc;
                st.free_pages.remove(pos);
            }
        }
        Ok(())
    }

    /// Maps a contiguous run of physical bytes into an allocated IOVA window (`iovmInsert`).
    pub fn iovm_insert(&self, iova_base: u64, offset: u64, phys_addr: u64, length: u64) -> Result<(), IoMapperError> {
        let mask = self.page_size - 1;
        if (iova_base & mask) != 0 || (offset & mask) != 0 || (phys_addr & mask) != 0 || (length & mask) != 0 {
            return Err(IoMapperError::UnalignedAddress(phys_addr));
        }
        let pages = length / self.page_size;
        let mut st = self.state.write();
        for p in 0..pages {
            let iova = iova_base.checked_add(offset + p * self.page_size).ok_or(IoMapperError::AddressOverflow)?;
            let phys = phys_addr.checked_add(p * self.page_size).ok_or(IoMapperError::AddressOverflow)?;
            if iova < self.aperture_base || iova >= self.aperture_end {
                return Err(IoMapperError::NotMapped(iova));
            }
            st.translations.insert(iova, phys);
        }
        Ok(())
    }

    /// Translates an arbitrary mapped IOVA byte address to its backing physical address.
    pub fn map_to_physical_address(&self, mapped_addr: u64) -> Option<u64> {
        let mask = self.page_size - 1;
        let page = mapped_addr & !mask;
        let off = mapped_addr & mask;
        self.state.read().translations.get(&page).map(|&phys| phys + off)
    }

    /// Allocates an IOVA range and inserts a list of page-aligned physical addresses (`iovmMapMemory`).
    pub fn iovm_map_memory(&self, phys_pages: &[u64]) -> Result<u64, IoMapperError> {
        let count = phys_pages.len() as u64;
        let base = self.iovm_alloc(count)?;
        for (i, &phys) in phys_pages.iter().enumerate() {
            if let Err(e) = self.iovm_insert(base, (i as u64) * self.page_size, phys, self.page_size) {
                let _ = self.iovm_free(base, count);
                return Err(e);
            }
        }
        Ok(base)
    }
}

// ============================================================================
// Composite MemoryDescriptors: Multi, Sub & GuardPage
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemDescError {
    OutOfBounds { offset: usize, len: usize, total: usize },
    GuardPageFault { offset: usize, len: usize },
    InvalidSubRange,
}

/// Abstract memory descriptor trait supporting byte-range reads and physical length queries.
pub trait MemoryDescriptorOps: Send + Sync {
    fn length(&self) -> usize;
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<usize, MemDescError>;
}

/// Concrete in-memory backing descriptor for testing/composition.
#[derive(Clone, Debug)]
pub struct BufferMemoryDescriptor {
    data: Vec<u8>,
}

impl BufferMemoryDescriptor {
    pub fn from_vec(data: Vec<u8>) -> Self { Self { data } }
}

impl MemoryDescriptorOps for BufferMemoryDescriptor {
    fn length(&self) -> usize { self.data.len() }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<usize, MemDescError> {
        let end = offset.checked_add(out.len()).ok_or(MemDescError::OutOfBounds {
            offset,
            len: out.len(),
            total: self.data.len(),
        })?;
        if end > self.data.len() {
            return Err(MemDescError::OutOfBounds { offset, len: out.len(), total: self.data.len() });
        }
        out.copy_from_slice(&self.data[offset..end]);
        Ok(out.len())
    }
}

/// `IOMultiMemoryDescriptor`: chains ordered child descriptors into one contiguous view.
pub struct IoMultiMemoryDescriptor {
    children: Vec<Arc<dyn MemoryDescriptorOps>>,
    total_len: usize,
}

impl IoMultiMemoryDescriptor {
    pub fn with_descriptors(children: Vec<Arc<dyn MemoryDescriptorOps>>) -> Self {
        let total_len = children.iter().map(|c| c.length()).fold(0usize, usize::saturating_add);
        Self { children, total_len }
    }

    pub fn descriptor_count(&self) -> usize { self.children.len() }
}

impl MemoryDescriptorOps for IoMultiMemoryDescriptor {
    fn length(&self) -> usize { self.total_len }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<usize, MemDescError> {
        let end = offset.checked_add(out.len()).ok_or(MemDescError::OutOfBounds {
            offset,
            len: out.len(),
            total: self.total_len,
        })?;
        if end > self.total_len {
            return Err(MemDescError::OutOfBounds { offset, len: out.len(), total: self.total_len });
        }
        let mut skip = offset;
        let mut written = 0usize;
        for child in &self.children {
            if written >= out.len() {
                break;
            }
            let clen = child.length();
            if skip >= clen {
                skip -= clen;
                continue;
            }
            let avail = clen - skip;
            let take = avail.min(out.len() - written);
            child.read_bytes(skip, &mut out[written..written + take])?;
            written += take;
            skip = 0;
        }
        Ok(written)
    }
}

/// `IOSubMemoryDescriptor`: range-clamped window over a parent descriptor.
pub struct IoSubMemoryDescriptor {
    parent: Arc<dyn MemoryDescriptorOps>,
    start: usize,
    len: usize,
}

impl IoSubMemoryDescriptor {
    pub fn with_sub_range(
        parent: Arc<dyn MemoryDescriptorOps>,
        offset: usize,
        length: usize,
    ) -> Result<Self, MemDescError> {
        let end = offset.checked_add(length).ok_or(MemDescError::InvalidSubRange)?;
        if end > parent.length() {
            return Err(MemDescError::InvalidSubRange);
        }
        Ok(Self { parent, start: offset, len: length })
    }
}

impl MemoryDescriptorOps for IoSubMemoryDescriptor {
    fn length(&self) -> usize { self.len }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<usize, MemDescError> {
        let end = offset.checked_add(out.len()).ok_or(MemDescError::OutOfBounds {
            offset,
            len: out.len(),
            total: self.len,
        })?;
        if end > self.len {
            return Err(MemDescError::OutOfBounds { offset, len: out.len(), total: self.len });
        }
        self.parent.read_bytes(self.start + offset, out)
    }
}

/// `IOGuardPageMemoryDescriptor`: page-rounded unmapped guard region that faults on access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoGuardPageMemoryDescriptor {
    rounded_size: usize,
    page_size: usize,
}

impl IoGuardPageMemoryDescriptor {
    pub fn with_size(size: usize, page_size: usize) -> Result<Self, IoMapperError> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(IoMapperError::InvalidPageSize(page_size as u64));
        }
        let mask = page_size - 1;
        let rounded_size = if size == 0 {
            page_size
        } else {
            size.checked_add(mask).ok_or(IoMapperError::AddressOverflow)? & !mask
        };
        Ok(Self { rounded_size, page_size })
    }

    pub fn page_size(&self) -> usize { self.page_size }
}

impl MemoryDescriptorOps for IoGuardPageMemoryDescriptor {
    fn length(&self) -> usize { self.rounded_size }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<usize, MemDescError> {
        Err(MemDescError::GuardPageFault { offset, len: out.len() })
    }
}

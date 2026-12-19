#![forbid(unsafe_code)]

//! Interval-Splitting VMA (`VmaSource`, `VmaArea`) & `ResidentPage` Descriptors.

use super::*;

#[derive(Clone)]
pub(crate) enum VmaSource {
    AnonymousZero,
    StaticBuffer {
        data: Arc<Vec<u8>>,
        data_offset: usize,
    },
    LazyFile {
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    },
    DriverSharedPhys {
        phys_addrs: Arc<Vec<u64>>,
        base_index: usize,
        writable: bool,
        mapped_in_pmap: bool,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    },
}

impl VmaSource {
    pub(crate) fn split_at_byte_delta(&self, delta: usize) -> (Self, Self) {
        let delta_u64 = delta as u64;
        match self {
            Self::AnonymousZero => (Self::AnonymousZero, Self::AnonymousZero),
            Self::StaticBuffer { data, data_offset } => (
                Self::StaticBuffer { data: Arc::clone(data), data_offset: *data_offset },
                Self::StaticBuffer { data: Arc::clone(data), data_offset: data_offset.saturating_add(delta) },
            ),
            Self::LazyFile { source, file_offset, valid_bytes } => (
                Self::LazyFile {
                    source: Arc::clone(source),
                    file_offset: *file_offset,
                    valid_bytes: (*valid_bytes).min(delta_u64),
                },
                Self::LazyFile {
                    source: Arc::clone(source),
                    file_offset: file_offset.saturating_add(delta_u64),
                    valid_bytes: valid_bytes.saturating_sub(delta_u64),
                },
            ),
            Self::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                mapped_in_pmap,
                keep_alive_frames,
                sim_rw_pages,
            } => (
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: *base_index,
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                    keep_alive_frames: keep_alive_frames.clone(),
                    sim_rw_pages: sim_rw_pages.clone(),
                },
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: base_index + (delta / PAGE_SIZE),
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                    keep_alive_frames: keep_alive_frames.clone(),
                    sim_rw_pages: sim_rw_pages.clone(),
                },
            ),
        }
    }
}

#[derive(Clone)]
pub(crate) struct VmaArea {
    pub(crate) start_vaddr: u64,
    pub(crate) size_bytes: usize,
    pub(crate) unaligned_len: usize,
    pub(crate) prot: VmProt,
    pub is_jit: bool,
    pub user_tag: u8,
    pub(crate) source: VmaSource,
}

impl VmaArea {
    #[inline]
    pub(crate) const fn end_vaddr(&self) -> u64 {
        self.start_vaddr + (self.size_bytes as u64)
    }
}

pub(crate) enum ResidentPage {
    ExclusiveHw(PhysFrame),
    SharedHw { frame: Arc<SharedCowFrame>, cow_writable: bool },
    ExternalPhys { phys_addr: u64, writable: bool },
    SimulatedPrivate(Box<[u8; PAGE_SIZE]>),
    SimulatedShared { bytes: Arc<[u8; PAGE_SIZE]>, cow_writable: bool },
    SimulatedSharedRw(Arc<IrqSpinLock<[u8; PAGE_SIZE]>>),
}

#[inline]
pub(crate) const fn align_up_page(size: usize) -> usize {
    (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

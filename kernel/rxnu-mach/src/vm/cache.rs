//! Demand-Paged `FilePageSource`, `VmProt`, `SharedCowFrame`, `SharedFilePageCache` & VMA Descriptors.

use super::*;
use core::sync::atomic::AtomicBool;

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_EAGER_MMAP_PREFAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL_EAGER_MMAP_CALLS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_EAGER_MMAP_PTES: AtomicU64 = AtomicU64::new(0);

/// Allocates a unique monotonic cache ID for a `FilePageSource` inode.
pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Enables or disables default eager `mmap` installation of already-cached `GLOBAL_FILE_PAGE_CACHE` frames
/// on newly created `TaskVmSpace` instances (`Stage M51` `SharedDylibAccelerator`).
pub fn set_global_eager_mmap_cached_prefault(enabled: bool) {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_global_eager_mmap_cached_prefault_enabled() -> bool {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.load(Ordering::Acquire)
}

/// Returns `(eager_mmap_calls_accelerated, eager_ptes_installed_without_pf)`.
pub fn eager_mmap_prefault_stats() -> (u64, u64) {
    (
        GLOBAL_EAGER_MMAP_CALLS.load(Ordering::Acquire),
        GLOBAL_EAGER_MMAP_PTES.load(Ordering::Acquire),
    )
}

#[inline]
pub(crate) fn record_eager_mmap_prefault(installed_ptes: u64) {
    if installed_ptes > 0 {
        GLOBAL_EAGER_MMAP_CALLS.fetch_add(1, Ordering::Relaxed);
        GLOBAL_EAGER_MMAP_PTES.fetch_add(installed_ptes, Ordering::Relaxed);
    }
}

/// Demand-paged file backing trait implemented by `RamFs` regular files and `ApfsStreamingVolume` inodes.
pub trait FilePageSource: Send + Sync {
    /// Unique stable identifier for `(file, version)` in `GLOBAL_FILE_PAGE_CACHE`.
    fn cache_id(&self) -> u64;
    /// Logical byte size of the backing file.
    fn file_len(&self) -> u64;
    /// Reads up to `dst.len()` bytes starting at `file_offset`, returning bytes read.
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn>;
}

/// Mach / POSIX VM protection flags (`VM_PROT_NONE = 0`, `VM_PROT_READ = 1`, `VM_PROT_WRITE = 2`, `VM_PROT_EXECUTE = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmProt {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl VmProt {
    pub const NONE: Self = Self {
        readable: false,
        writable: false,
        executable: false,
    };
    pub const RO: Self = Self {
        readable: true,
        writable: false,
        executable: false,
    };
    pub const RW: Self = Self {
        readable: true,
        writable: true,
        executable: false,
    };
    pub const RX: Self = Self {
        readable: true,
        writable: false,
        executable: true,
    };

    #[inline]
    pub const fn is_none(self) -> bool {
        !self.readable && !self.writable && !self.executable
    }

    #[inline]
    pub const fn to_mach_prot(self) -> i32 {
        (if self.readable { 1 } else { 0 })
            | (if self.writable { 2 } else { 0 })
            | (if self.executable { 4 } else { 0 })
    }

    pub const fn from_mach_prot(prot: i32) -> Result<Self, KernReturn> {
        let readable = (prot & 0x01) != 0;
        let writable = (prot & 0x02) != 0;
        let executable = (prot & 0x04) != 0;
        if writable && executable {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(Self {
            readable,
            writable,
            executable,
        })
    }

    pub const fn to_page_perms(self) -> Result<PagePerms, KernReturn> {
        if self.writable && self.executable {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(PagePerms {
            writable: self.writable,
            executable: self.executable,
            user: true,
            uncacheable: false,
        })
    }

    #[inline]
    pub(crate) const fn to_readonly_cow_perms(self) -> PagePerms {
        PagePerms {
            writable: false,
            executable: self.executable,
            user: true,
            uncacheable: false,
        }
    }
}

#[derive(Clone)]
pub enum VmPmapMode {
    HostSimulated,
    SharedKernelPmap,
    IsolatedCr3(Arc<UserPmap>),
}

impl VmPmapMode {
    #[inline]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::HostSimulated)
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        match self {
            Self::HostSimulated => 0,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        }
    }

    pub(crate) fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Ok(()),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    pub(crate) fn map_4k_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Ok(()),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_slice(start_vaddr, phys_addrs, perms),
        }
    }

    pub(super) fn set_perms_4k_no_shootdown(
        &self,
        vaddr: u64,
        perms: PagePerms,
    ) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Ok(()),
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_no_flush(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_no_shootdown(vaddr, perms),
        }
    }

    pub(super) fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotMapped),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k_no_flush(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k_no_shootdown(vaddr),
        }
    }

    pub(super) fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        match self {
            Self::HostSimulated => {}
            Self::SharedKernelPmap => KERNEL_PMAP.shootdown_tlb_range(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.shootdown_tlb_range(start_vaddr, page_count),
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated => None,
            Self::SharedKernelPmap => KERNEL_PMAP.translate(vaddr),
            Self::IsolatedCr3(up) => up.translate(vaddr),
        }
    }

    pub(crate) fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    pub(crate) fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_to_mapped_vaddr(vaddr, src),
            Self::IsolatedCr3(up) => up.copy_to_mapped_vaddr(vaddr, src),
        }
    }
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VMAs and `GLOBAL_FILE_PAGE_CACHE`.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    /// Allocates a physical frame (already zeroed by `alloc_frame()`) and copies `init_bytes`
    /// without redundant 4 KiB heap allocation or double zero-filling trailing bytes.
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        if init_bytes.len() > PAGE_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        if !init_bytes.is_empty() && rxnu_hal::mm::copy_to_phys(pa, init_bytes).is_err() {
            if KERNEL_PMAP
                .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, init_bytes)
                .is_err()
            {
                dealloc_frame(frame);
                return Err(KernReturn::Failure);
            }
        }
        Ok(Arc::new(Self { frame: Some(frame) }))
    }

    /// Wraps an already-populated `PhysFrame` directly as a `SharedCowFrame` (`O(1)` zero-copy `fork` CoW!).
    pub fn from_owned_frame(frame: PhysFrame) -> Arc<Self> {
        Arc::new(Self { frame: Some(frame) })
    }

    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.frame.as_ref().map(|f| f.phys_addr()).unwrap_or(0)
    }
}

impl Drop for SharedCowFrame {
    fn drop(&mut self) {
        if let Some(f) = self.frame.take() {
            dealloc_frame(f);
        }
    }
}

struct CachedPageEntry {
    hw_frame: Option<Arc<SharedCowFrame>>,
    sim_bytes: Option<Arc<[u8; PAGE_SIZE]>>,
}

struct SharedFilePageCache {
    entries: BTreeMap<(u64, u64, u16), CachedPageEntry>,
    hits: u64,
    misses: u64,
}

impl SharedFilePageCache {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
        }
    }
}

static GLOBAL_FILE_PAGE_CACHE: IrqSpinLock<SharedFilePageCache> =
    IrqSpinLock::new(SharedFilePageCache::new());

static GLOBAL_VM_DEMAND_FAULTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_VM_COW_FAULTS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_VM_FILE_FAULTS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn record_global_demand_fault() {
    GLOBAL_VM_DEMAND_FAULTS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn record_global_cow_fault() {
    GLOBAL_VM_COW_FAULTS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) fn record_global_file_fault() {
    GLOBAL_VM_FILE_FAULTS.fetch_add(1, Ordering::Relaxed);
}

/// Returns `(demand_zero_faults, cow_faults, file_pageins)` resolved across all tasks since boot.
pub fn global_vm_fault_stats() -> (u64, u64, u64) {
    (
        GLOBAL_VM_DEMAND_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_COW_FAULTS.load(Ordering::Acquire),
        GLOBAL_VM_FILE_FAULTS.load(Ordering::Acquire),
    )
}

/// Returns `(cached_page_count, cache_hits, cache_misses)` of the global cross-`CR3` file page cache.
pub fn global_page_cache_stats() -> (usize, u64, u64) {
    let g = GLOBAL_FILE_PAGE_CACHE.lock();
    (g.entries.len(), g.hits, g.misses)
}

/// Invalidates all cached pages belonging to `cache_id` (called when a mutable file is modified/unlinked).
pub fn invalidate_global_page_cache_file(cache_id: u64) {
    if cache_id == 0 {
        return;
    }
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    g.entries.retain(|&(cid, _, _), _| cid != cache_id);
}

/// Pre-warms up to `max_pages` 4 KiB pages starting at `start_offset` of `source` into `GLOBAL_FILE_PAGE_CACHE`.
pub fn warm_file_page_cache_range(
    source: &Arc<dyn FilePageSource>,
    start_offset: u64,
    max_pages: usize,
    use_hw: bool,
) -> usize {
    let flen = source.file_len();
    let aligned_start = start_offset & !0xFFFu64;
    if aligned_start >= flen || max_pages == 0 || source.cache_id() == 0 {
        return 0;
    }
    let mut warmed = 0usize;
    for idx in 0..max_pages {
        let off = aligned_start.saturating_add((idx as u64) * (PAGE_SIZE as u64));
        if off >= flen {
            break;
        }
        let valid = ((flen - off) as usize).min(PAGE_SIZE);
        let ok = if use_hw {
            fetch_or_populate_hw_page_cache(source, off, valid).is_ok()
        } else {
            fetch_or_populate_sim_page_cache(source, off, valid).is_ok()
        };
        if !ok {
            break;
        }
        warmed += 1;
    }
    warmed
}

pub(crate) fn collect_cached_hw_frames_for_mmap(
    cid: u64,
    file_offset: u64,
    clamped_valid: u64,
    max_pages: usize,
) -> Vec<(u64, Arc<SharedCowFrame>)> {
    if cid == 0 || clamped_valid == 0 || max_pages == 0 {
        return Vec::new();
    }
    let total_pages = (clamped_valid.div_ceil(PAGE_SIZE as u64) as usize).min(max_pages);
    let mut out = Vec::new();
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for i in 0..total_pages {
        let rel_off = (i as u64) * (PAGE_SIZE as u64);
        let valid_in_page = ((clamped_valid - rel_off) as usize).min(PAGE_SIZE);
        let key = (cid, file_offset + rel_off, valid_in_page as u16);
        if let Some(f) = g.entries.get(&key).and_then(|e| e.hw_frame.as_ref()).cloned() {
            g.hits += 1;
            out.push((rel_off, f));
        }
    }
    out
}

pub(crate) fn collect_cached_sim_pages_for_mmap(
    cid: u64,
    file_offset: u64,
    clamped_valid: u64,
    max_pages: usize,
) -> Vec<(u64, Arc<[u8; PAGE_SIZE]>)> {
    if cid == 0 || clamped_valid == 0 || max_pages == 0 {
        return Vec::new();
    }
    let total_pages = (clamped_valid.div_ceil(PAGE_SIZE as u64) as usize).min(max_pages);
    let mut out = Vec::new();
    let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
    for i in 0..total_pages {
        let rel_off = (i as u64) * (PAGE_SIZE as u64);
        let valid_in_page = ((clamped_valid - rel_off) as usize).min(PAGE_SIZE);
        let key = (cid, file_offset + rel_off, valid_in_page as u16);
        if let Some(b) = g.entries.get(&key).and_then(|e| e.sim_bytes.as_ref()).cloned() {
            g.hits += 1;
            out.push((rel_off, b));
        }
    }
    out
}

pub(crate) fn fetch_or_populate_hw_page_cache(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<Arc<SharedCowFrame>, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        if let Some(f) = g.entries.get(&key).and_then(|e| e.hw_frame.as_ref()).cloned() {
            g.hits += 1;
            return Ok(f);
        }
    }

    // Perform backing file / streaming APFS read OUTSIDE the global page-cache spinlock!
    let new_frame = if valid_bytes == 0 {
        SharedCowFrame::alloc_with_data(&[])?
    } else {
        let clamped = valid_bytes.min(PAGE_SIZE);
        let mut page_buf = [0u8; PAGE_SIZE];
        let n = source.read_at(file_page_offset, &mut page_buf[..clamped])?;
        SharedCowFrame::alloc_with_data(&page_buf[..n.min(clamped)])?
    };

    if cid != 0 {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        if let Some(existing) = g.entries.get(&key).and_then(|e| e.hw_frame.as_ref()).cloned() {
            g.hits += 1;
            return Ok(existing);
        }
        g.misses += 1;
        if !g.entries.contains_key(&key) && g.entries.len() >= MAX_GLOBAL_PAGE_CACHE_FRAMES {
            if let Some(&first_k) = g.entries.keys().next() {
                g.entries.remove(&first_k);
            }
        }
        let ent = g.entries.entry(key).or_insert(CachedPageEntry {
            hw_frame: None,
            sim_bytes: None,
        });
        ent.hw_frame = Some(Arc::clone(&new_frame));
    }
    Ok(new_frame)
}

pub(crate) fn fetch_or_populate_sim_page_cache(
    source: &Arc<dyn FilePageSource>,
    file_page_offset: u64,
    valid_bytes: usize,
) -> Result<Arc<[u8; PAGE_SIZE]>, KernReturn> {
    let cid = source.cache_id();
    let key = (cid, file_page_offset, valid_bytes as u16);
    if cid != 0 {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        if let Some(b) = g.entries.get(&key).and_then(|e| e.sim_bytes.as_ref()).cloned() {
            g.hits += 1;
            return Ok(b);
        }
    }

    let mut page_buf = [0u8; PAGE_SIZE];
    if valid_bytes > 0 {
        let _ = source.read_at(file_page_offset, &mut page_buf[..valid_bytes])?;
    }
    let arc_bytes = Arc::new(page_buf);

    if cid != 0 {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        if let Some(existing) = g.entries.get(&key).and_then(|e| e.sim_bytes.as_ref()).cloned() {
            g.hits += 1;
            return Ok(existing);
        }
        g.misses += 1;
        if !g.entries.contains_key(&key) && g.entries.len() >= MAX_GLOBAL_PAGE_CACHE_FRAMES {
            if let Some(&first_k) = g.entries.keys().next() {
                g.entries.remove(&first_k);
            }
        }
        let ent = g.entries.entry(key).or_insert(CachedPageEntry {
            hw_frame: None,
            sim_bytes: None,
        });
        ent.sim_bytes = Some(Arc::clone(&arc_bytes));
    }
    Ok(arc_bytes)
}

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
                Self::StaticBuffer {
                    data: Arc::clone(data),
                    data_offset: *data_offset,
                },
                Self::StaticBuffer {
                    data: Arc::clone(data),
                    data_offset: data_offset.saturating_add(delta),
                },
            ),
            Self::LazyFile {
                source,
                file_offset,
                valid_bytes,
            } => (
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
    SharedHw {
        frame: Arc<SharedCowFrame>,
        cow_writable: bool,
    },
    ExternalPhys {
        phys_addr: u64,
        writable: bool,
    },
    SimulatedPrivate(Box<[u8; PAGE_SIZE]>),
    SimulatedShared {
        bytes: Arc<[u8; PAGE_SIZE]>,
        cow_writable: bool,
    },
    SimulatedSharedRw(Arc<IrqSpinLock<[u8; PAGE_SIZE]>>),
}

#[inline]
pub(crate) const fn align_up_page(size: usize) -> usize {
    (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

impl super::TaskVmSpace {
    /// Implements XNU `mach_make_memory_entry_64` (`MIG 4817`):
    /// - `MAP_MEM_NAMED_CREATE` (`0x02_0000`): allocates a fresh zero-filled shared memory entry;
    /// - `MAP_MEM_VM_COPY` (`0x20_0000`): snapshots `[offset_va .. offset_va + size]` into an immutable copy entry;
    /// - default / `MAP_MEM_VM_SHARE` (`0x40_0000`): pins and exports live shared physical pages backing `[offset_va .. offset_va + size]`.
    pub fn create_mach_named_memory_entry(
        &mut self,
        size: usize,
        offset_va: u64,
        permission: i32,
    ) -> Result<(Arc<crate::MachNamedMemoryEntry>, u64), KernReturn> {
        const MAP_MEM_NAMED_CREATE: i32 = 0x0002_0000;
        const MAP_MEM_VM_COPY: i32 = 0x0020_0000;

        let prot_bits = if (permission & 0x07) != 0 {
            permission & 0x07
        } else {
            0x03
        };
        if (permission & MAP_MEM_VM_COPY) != 0 && (permission & MAP_MEM_NAMED_CREATE) == 0 {
            if size == 0 {
                return Err(KernReturn::InvalidArgument);
            }
            let bytes = self.read_user_bytes(offset_va, size)?;
            let entry = Arc::new(crate::MachNamedMemoryEntry {
                byte_len: size,
                protection: prot_bits,
                backing: crate::NamedEntryBacking::CopyBytes(Arc::new(bytes)),
            });
            return Ok((entry, size as u64));
        }

        if (permission & MAP_MEM_NAMED_CREATE) != 0 || offset_va == 0 {
            let aligned = align_up_page(size.max(PAGE_SIZE));
            let pages = aligned / PAGE_SIZE;
            if self.uses_hardware_pmap() {
                let mut phys = Vec::with_capacity(pages);
                let mut frames = Vec::with_capacity(pages);
                for _ in 0..pages {
                    let scf = SharedCowFrame::alloc_with_data(&[])?;
                    phys.push(scf.phys_addr());
                    frames.push(scf);
                }
                let entry = Arc::new(crate::MachNamedMemoryEntry {
                    byte_len: aligned,
                    protection: prot_bits,
                    backing: crate::NamedEntryBacking::SharedPages {
                        phys_addrs: Arc::new(phys),
                        keep_alive_frames: Some(Arc::new(frames)),
                        sim_rw_pages: None,
                    },
                });
                return Ok((entry, aligned as u64));
            } else {
                let mut phys = Vec::with_capacity(pages);
                let mut sim_pages = Vec::with_capacity(pages);
                for i in 0..pages {
                    phys.push(((i + 1) * PAGE_SIZE) as u64);
                    sim_pages.push(Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE])));
                }
                let entry = Arc::new(crate::MachNamedMemoryEntry {
                    byte_len: aligned,
                    protection: prot_bits,
                    backing: crate::NamedEntryBacking::SharedPages {
                        phys_addrs: Arc::new(phys),
                        keep_alive_frames: None,
                        sim_rw_pages: Some(Arc::new(sim_pages)),
                    },
                });
                return Ok((entry, aligned as u64));
            }
        }

        let page_start = offset_va & !0xFFFu64;
        let sub_off = (offset_va & 0xFFF) as usize;
        let span = align_up_page(sub_off.saturating_add(size.max(1)));
        let pages = span / PAGE_SIZE;
        let is_hw = self.uses_hardware_pmap();
        let mut phys = Vec::with_capacity(pages);
        let mut frames = Vec::new();
        let mut sim_pages = Vec::new();

        for i in 0..pages {
            let va = page_start + (i as u64) * (PAGE_SIZE as u64);
            let cur_bytes = self.read_user_bytes(va, PAGE_SIZE)?;
            if is_hw {
                let pa = match self.resident.remove(&va) {
                    Some(ResidentPage::ExclusiveHw(frame)) => {
                        let scf = SharedCowFrame::from_owned_frame(frame);
                        let p = scf.phys_addr();
                        self.resident.insert(
                            va,
                            ResidentPage::ExternalPhys {
                                phys_addr: p,
                                writable: true,
                            },
                        );
                        frames.push(scf);
                        p
                    }
                    Some(ResidentPage::ExternalPhys { phys_addr, writable }) => {
                        self.resident.insert(
                            va,
                            ResidentPage::ExternalPhys { phys_addr, writable },
                        );
                        phys_addr
                    }
                    _ => {
                        let scf = SharedCowFrame::alloc_with_data(&cur_bytes)?;
                        let p = scf.phys_addr();
                        self.pmap_mode
                            .map_4k(va, p, PagePerms::USER_RW)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        self.resident.insert(
                            va,
                            ResidentPage::ExternalPhys {
                                phys_addr: p,
                                writable: true,
                            },
                        );
                        frames.push(scf);
                        p
                    }
                };
                phys.push(pa);
            } else {
                let sp = match self.resident.remove(&va) {
                    Some(ResidentPage::SimulatedSharedRw(existing)) => existing,
                    Some(ResidentPage::SimulatedPrivate(b)) => Arc::new(IrqSpinLock::new(*b)),
                    _ => {
                        let mut arr = [0u8; PAGE_SIZE];
                        arr.copy_from_slice(&cur_bytes);
                        Arc::new(IrqSpinLock::new(arr))
                    }
                };
                self.resident
                    .insert(va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
                phys.push(((i + 1) * PAGE_SIZE) as u64);
                sim_pages.push(sp);
            }
        }

        let keep_arc = if frames.is_empty() {
            None
        } else {
            Some(Arc::new(frames))
        };
        if let (Some(ref ka), Some(vma)) = (&keep_arc, self.vmas.get_mut(&page_start)) {
            if vma.size_bytes == span && !matches!(vma.source, VmaSource::DriverSharedPhys { .. }) {
                vma.source = VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::new(phys.clone()),
                    base_index: 0,
                    writable: vma.prot.writable,
                    mapped_in_pmap: is_hw,
                    keep_alive_frames: Some(Arc::clone(ka)),
                    sim_rw_pages: None,
                };
            }
        }
        let entry = Arc::new(crate::MachNamedMemoryEntry {
            byte_len: span,
            protection: prot_bits,
            backing: crate::NamedEntryBacking::SharedPages {
                phys_addrs: Arc::new(phys),
                keep_alive_frames: keep_arc,
                sim_rw_pages: if is_hw { None } else { Some(Arc::new(sim_pages)) },
            },
        });
        Ok((entry, span as u64))
    }
}

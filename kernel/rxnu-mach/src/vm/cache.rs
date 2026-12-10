//! Demand-Paged `FilePageSource`, `VmProt`, `SharedCowFrame`, `SharedFilePageCache` & VMA Descriptors.

use super::*;

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);

/// Allocates a unique monotonic cache ID for a `FilePageSource` inode.
pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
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

    pub(crate) fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated => Ok(0),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k(vaddr),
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
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        if init_bytes.len() > PAGE_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        let mut page = vec![0u8; PAGE_SIZE];
        page[..init_bytes.len()].copy_from_slice(init_bytes);
        KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, &page)
            .map_err(|_| KernReturn::Failure)?;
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
    let mut page_buf = vec![0u8; PAGE_SIZE];
    if valid_bytes > 0 {
        let _ = source.read_at(file_page_offset, &mut page_buf[..valid_bytes])?;
    }
    let new_frame = SharedCowFrame::alloc_with_data(&page_buf)?;

    if cid != 0 {
        let mut g = GLOBAL_FILE_PAGE_CACHE.lock();
        if let Some(existing) = g.entries.get(&key).and_then(|e| e.hw_frame.as_ref()).cloned() {
            g.hits += 1;
            return Ok(existing);
        }
        g.misses += 1;
        if g.entries.len() >= MAX_GLOBAL_PAGE_CACHE_FRAMES {
            if let Some(&first_k) = g.entries.keys().next() {
                g.entries.remove(&first_k);
            }
        }
        g.entries.insert(
            key,
            CachedPageEntry {
                hw_frame: Some(Arc::clone(&new_frame)),
                sim_bytes: None,
            },
        );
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
        g.entries.insert(
            key,
            CachedPageEntry {
                hw_frame: None,
                sim_bytes: Some(Arc::clone(&arc_bytes)),
            },
        );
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
    pub(crate) size_bytes: usize,     // 4 KiB page-aligned span used for hardware paging & splitting
    pub(crate) unaligned_len: usize,  // exact requested byte length (preserved for OOL zero-copy slice lookup)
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

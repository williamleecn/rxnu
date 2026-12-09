//! Per-Task Virtual Memory Space (`TaskVmSpace`) — Stage M22 Interval-Splitting VMA Engine:
//! 1. Independent per-process 4-level `CR3` hardware page tables (`UserPmap`) OR shared kernel `Pmap`.
//! 2. Interval-splitting VMA tree (`BTreeMap<u64, VmaArea>`) supporting `PROT_NONE` address reservations,
//!    `MAP_FIXED` sub-range carving/overwrite (`dyld4` 6-segment dylib loader), sub-range `mprotect`,
//!    and sub-range `munmap` (with POSIX unmapped-hole tolerance).
//! 3. Lazy File-Backed `#PF` Demand Paging (`FilePageSource`) with automatic BSS tail zero-fill
//!    (`filesize < vmsize`), `MAP_PRIVATE` Copy-on-Write (`CoW`), and a global cross-`CR3` read-only
//!    `SharedFilePageCache` (`GLOBAL_FILE_PAGE_CACHE`) so `204 MiB` of macOS 15.2 dylibs share single
//!    physical frames across all processes with zero upfront memory explosion.
//! 4. Transparent kernel `read_user_bytes` / `write_user_bytes` auto-faulting across multi-VMA spans.

use crate::KernReturn;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::USER_CANONICAL_LIMIT;
use rxnu_hal::mm::{
    alloc_frame, dealloc_frame, PagePerms, PhysFrame, UserPmap, KERNEL_PMAP, PAGE_SIZE,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::HalError;

/// User-space dynamic VM allocation base (`8 GiB`, cleanly above 4GiB `__PAGEZERO` and executable segment).
pub const USER_TASK_VM_ALLOC_BASE: u64 = 0x0000_0002_0000_0000;

/// Maximum 4 KiB read-only file pages retained in `GLOBAL_FILE_PAGE_CACHE` (`32,768` pages = `128 MiB`).
pub const MAX_GLOBAL_PAGE_CACHE_FRAMES: usize = 32_768;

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
    const fn to_readonly_cow_perms(self) -> PagePerms {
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

    fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Ok(()),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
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

    fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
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

fn fetch_or_populate_hw_page_cache(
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

fn fetch_or_populate_sim_page_cache(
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
enum VmaSource {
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
    },
}

impl VmaSource {
    fn split_at_byte_delta(&self, delta: usize) -> (Self, Self) {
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
            } => (
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: *base_index,
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                },
                Self::DriverSharedPhys {
                    phys_addrs: Arc::clone(phys_addrs),
                    base_index: base_index + (delta / PAGE_SIZE),
                    writable: *writable,
                    mapped_in_pmap: *mapped_in_pmap,
                },
            ),
        }
    }
}

#[derive(Clone)]
struct VmaArea {
    start_vaddr: u64,
    size_bytes: usize,     // 4 KiB page-aligned span used for hardware paging & splitting
    unaligned_len: usize,  // exact requested byte length (preserved for OOL zero-copy slice lookup)
    prot: VmProt,
    source: VmaSource,
}

impl VmaArea {
    #[inline]
    const fn end_vaddr(&self) -> u64 {
        self.start_vaddr + (self.size_bytes as u64)
    }
}

enum ResidentPage {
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
}

#[inline]
const fn align_up_page(size: usize) -> usize {
    (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// Manages a user task's Mach VM allocations, interval-splitting VMAs, lazy file `mmap`s, CoW pages, and driver grants.
pub struct TaskVmSpace {
    next_vaddr: u64,
    pmap_mode: VmPmapMode,
    vmas: BTreeMap<u64, VmaArea>,
    resident: BTreeMap<u64, ResidentPage>,
    pub demand_faults_resolved: u64,
    pub cow_faults_resolved: u64,
    pub file_faults_resolved: u64,
}

impl TaskVmSpace {
    pub fn new(use_hardware_pmap: bool) -> Self {
        Self::with_slot(use_hardware_pmap, 0)
    }

    pub fn with_slot(use_hardware_pmap: bool, slot: u64) -> Self {
        Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE + slot * 0x0100_0000,
            pmap_mode: if use_hardware_pmap {
                VmPmapMode::SharedKernelPmap
            } else {
                VmPmapMode::HostSimulated
            },
            vmas: BTreeMap::new(),
            resident: BTreeMap::new(),
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
        }
    }

    /// Creates a `TaskVmSpace` backed by its own dedicated hardware `CR3` 4-level page table (`UserPmap`)!
    pub fn new_isolated_cr3() -> Result<Self, KernReturn> {
        let up = UserPmap::new().map_err(|_| KernReturn::ResourceShortage)?;
        Ok(Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE,
            pmap_mode: VmPmapMode::IsolatedCr3(Arc::new(up)),
            vmas: BTreeMap::new(),
            resident: BTreeMap::new(),
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
        })
    }

    pub fn set_use_hardware_pmap(&mut self, enabled: bool) {
        if enabled {
            if matches!(self.pmap_mode, VmPmapMode::HostSimulated) {
                self.pmap_mode = VmPmapMode::SharedKernelPmap;
            }
        } else {
            self.pmap_mode = VmPmapMode::HostSimulated;
        }
    }

    #[inline]
    pub const fn uses_hardware_pmap(&self) -> bool {
        self.pmap_mode.is_hardware_backed()
    }

    #[inline]
    pub const fn is_isolated_cr3(&self) -> bool {
        matches!(self.pmap_mode, VmPmapMode::IsolatedCr3(_))
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.pmap_mode.cr3_phys()
    }

    #[inline]
    pub fn vma_count(&self) -> usize {
        self.vmas.len()
    }

    #[inline]
    pub fn resident_page_count(&self) -> usize {
        self.resident.len()
    }

    #[inline]
    pub fn translate_vaddr(&self, vaddr: u64) -> Option<u64> {
        self.pmap_mode.translate(vaddr)
    }

    /// Exports `(vaddr, phys_addr, perms)` of all hardware-mapped pages in this `TaskVmSpace`
    /// (used to mirror slid `dyld_shared_cache` pages into isolated `CR3` processes without copying!).
    pub fn export_physical_mappings(&self) -> Vec<(u64, u64, PagePerms)> {
        let mut out = Vec::new();
        if !self.uses_hardware_pmap() {
            return out;
        }
        for vma in self.vmas.values() {
            let Ok(perms) = vma.prot.to_page_perms() else {
                continue;
            };
            let pages = vma.size_bytes / PAGE_SIZE;
            for i in 0..pages {
                let va = vma.start_vaddr + (i as u64) * (PAGE_SIZE as u64);
                if let Some(pa) = self.pmap_mode.translate(va) {
                    out.push((va, pa & !0xFFFu64, perms));
                }
            }
        }
        out
    }

    /// Mirrors shared physical pages (such as `dyld_shared_cache` at `0x7FF8_0020_0000`) into this `TaskVmSpace`!
    pub fn mirror_shared_phys_mappings(
        &mut self,
        pages: &[(u64, u64, PagePerms)],
    ) -> Result<(), KernReturn> {
        if !self.is_isolated_cr3() {
            return Ok(());
        }
        for &(va, pa, perms) in pages {
            if self.find_vma_containing(va).is_some() {
                continue;
            }
            self.pmap_mode
                .map_4k(va, pa, perms)
                .map_err(|_| KernReturn::ResourceShortage)?;
            let prot = VmProt {
                readable: true,
                writable: perms.writable,
                executable: perms.executable,
            };
            self.vmas.insert(
                va,
                VmaArea {
                    start_vaddr: va,
                    size_bytes: PAGE_SIZE,
                    unaligned_len: PAGE_SIZE,
                    prot,
                    source: VmaSource::DriverSharedPhys {
                        phys_addrs: Arc::new(vec![pa]),
                        base_index: 0,
                        writable: perms.writable,
                        mapped_in_pmap: true,
                    },
                },
            );
            self.resident.insert(
                va,
                ResidentPage::ExternalPhys {
                    phys_addr: pa,
                    writable: perms.writable,
                },
            );
        }
        Ok(())
    }

    fn find_vma_containing(&self, vaddr: u64) -> Option<&VmaArea> {
        let (_, vma) = self.vmas.range(..=vaddr).next_back()?;
        if vaddr < vma.end_vaddr() {
            Some(vma)
        } else {
            None
        }
    }

    /// Queries the first VMA whose `[start_vaddr, end_vaddr)` has `end_vaddr > query_addr`
    /// (implementing XNU `mach_vm_region` / `mach_vm_region_recurse` semantics).
    pub fn query_vm_region(&self, query_addr: u64) -> Option<(u64, u64, VmProt)> {
        if let Some(vma) = self.find_vma_containing(query_addr) {
            return Some((vma.start_vaddr, vma.size_bytes as u64, vma.prot));
        }
        let (_, next_vma) = self.vmas.range(query_addr..).next()?;
        Some((next_vma.start_vaddr, next_vma.size_bytes as u64, next_vma.prot))
    }

    /// Finds a non-overlapping canonical user virtual address range of `size_bytes` satisfying `(addr & align_mask) == 0`.
    pub fn reserve_va_range_aligned(&mut self, size_bytes: usize, align_mask: u64) -> Result<u64, KernReturn> {
        let aligned = align_up_page(size_bytes.max(PAGE_SIZE));
        let eff_mask = if align_mask <= 0xFFF {
            0xFFFu64
        } else {
            let next_pow2 = (align_mask.saturating_add(1)).next_power_of_two();
            next_pow2.saturating_sub(1).max(0xFFF)
        };
        let base_start = self.next_vaddr.max(USER_TASK_VM_ALLOC_BASE);
        let mut cand = base_start.checked_add(eff_mask).ok_or(KernReturn::NoSpace)? & !eff_mask;
        loop {
            let end = cand
                .checked_add(aligned as u64)
                .ok_or(KernReturn::NoSpace)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::NoSpace);
            }
            if let Some((_, vma)) = self.vmas.range(..end).next_back() {
                if vma.end_vaddr() > cand {
                    cand = vma
                        .end_vaddr()
                        .saturating_add(PAGE_SIZE as u64)
                        .checked_add(eff_mask)
                        .ok_or(KernReturn::NoSpace)?
                        & !eff_mask;
                    continue;
                }
            }
            if eff_mask <= 0x1F_FFFF {
                self.next_vaddr = end.saturating_add(PAGE_SIZE as u64);
            }
            return Ok(cand);
        }
    }

    /// Finds a non-overlapping canonical user virtual address range of `size_bytes`.
    fn reserve_va_range(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        self.reserve_va_range_aligned(size_bytes, 0xFFF)
    }

    fn check_no_overlap(&self, vaddr: u64, aligned_size: usize) -> Result<(), KernReturn> {
        if vaddr == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let end = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        if let Some((_, prev)) = self.vmas.range(..end).next_back() {
            if prev.end_vaddr() > vaddr {
                return Err(KernReturn::NoSpace);
            }
        }
        Ok(())
    }

    /// Splits any VMA straddling the 4 KiB page boundary `split_va` into `[start, split_va)` and `[split_va, end)`.
    fn split_vma_at(&mut self, split_va: u64) {
        if (split_va & 0xFFF) != 0 {
            return;
        }
        let Some((&start_va, vma_ref)) = self.vmas.range(..split_va).next_back() else {
            return;
        };
        let end_va = vma_ref.end_vaddr();
        if split_va <= start_va || split_va >= end_va {
            return;
        }
        let orig = self.vmas.remove(&start_va).unwrap();
        let left_size = (split_va - start_va) as usize;
        let right_size = orig.size_bytes - left_size;
        let (left_src, right_src) = orig.source.split_at_byte_delta(left_size);

        self.vmas.insert(
            start_va,
            VmaArea {
                start_vaddr: start_va,
                size_bytes: left_size,
                unaligned_len: orig.unaligned_len.min(left_size),
                prot: orig.prot,
                source: left_src,
            },
        );
        self.vmas.insert(
            split_va,
            VmaArea {
                start_vaddr: split_va,
                size_bytes: right_size,
                unaligned_len: orig.unaligned_len.saturating_sub(left_size).max(right_size),
                prot: orig.prot,
                source: right_src,
            },
        );
    }

    fn release_resident_page_entry(&self, page_va: u64, entry: ResidentPage) {
        if self.uses_hardware_pmap() {
            let _ = self.pmap_mode.unmap_4k(page_va);
        }
        if let ResidentPage::ExclusiveHw(frame) = entry {
            dealloc_frame(frame);
        }
    }

    /// Unmaps `[vaddr .. vaddr + align_up(size_bytes, 4096))`, splitting any straddling VMAs at both
    /// boundaries and releasing all resident physical frames in the unmapped interval (`munmap` `#73` & `MAP_FIXED`).
    pub fn unmap_range(&mut self, vaddr: u64, size_bytes: usize) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        let vma_keys: Vec<u64> = self
            .vmas
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        for k in vma_keys {
            self.vmas.remove(&k);
        }

        let res_keys: Vec<u64> = self
            .resident
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        for page_va in res_keys {
            if let Some(entry) = self.resident.remove(&page_va) {
                self.release_resident_page_entry(page_va, entry);
            }
        }
        Ok(())
    }

    pub fn unmap_region(&mut self, vaddr: u64) -> Result<(), KernReturn> {
        let page_va = vaddr & !0xFFFu64;
        let Some(vma) = self.find_vma_containing(page_va) else {
            return Err(KernReturn::InvalidAddress);
        };
        let start = vma.start_vaddr;
        let sz = vma.size_bytes;
        self.unmap_range(start, sz)
    }

    /// Eagerly maps `[vaddr .. vaddr + align_up(size_bytes, 4096))` without overwriting existing VMAs.
    pub fn map_fixed_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        self.map_range_with_data_inner(vaddr, size_bytes, init_data, prot, false)
    }

    /// Eagerly maps `[vaddr .. vaddr + align_up(size_bytes, 4096))`, carving/overwriting any overlapping VMA (`MAP_FIXED`).
    pub fn map_fixed_overwrite_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        self.map_range_with_data_inner(vaddr, size_bytes, init_data, prot, true)
    }

    fn map_range_with_data_inner(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
        allow_overwrite: bool,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 || init_data.len() > size_bytes {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let pages = aligned_size / PAGE_SIZE;

        if allow_overwrite {
            if vaddr == 0
                || vaddr
                    .checked_add(aligned_size as u64)
                    .map_or(true, |e| e > USER_CANONICAL_LIMIT)
            {
                return Err(KernReturn::InvalidAddress);
            }
            self.unmap_range(vaddr, aligned_size)?;
        } else {
            self.check_no_overlap(vaddr, aligned_size)?;
        }

        let is_hw = self.uses_hardware_pmap();
        for i in 0..pages {
            let page_va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            let mut page_buf = [0u8; PAGE_SIZE];
            let src_start = i * PAGE_SIZE;
            if src_start < init_data.len() {
                let take = (init_data.len() - src_start).min(PAGE_SIZE);
                page_buf[..take].copy_from_slice(&init_data[src_start..src_start + take]);
            }
            if is_hw {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                if !prot.is_none() {
                    if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                }
                KERNEL_PMAP
                    .copy_to_mapped_vaddr(
                        rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + frame.phys_addr(),
                        &page_buf,
                    )
                    .map_err(|_| KernReturn::Failure)?;
                self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
            } else {
                self.resident
                    .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        let source = if !is_hw && !prot.writable {
            let mut full = vec![0u8; aligned_size];
            full[..init_data.len()].copy_from_slice(init_data);
            VmaSource::StaticBuffer {
                data: Arc::new(full),
                data_offset: 0,
            }
        } else {
            VmaSource::AnonymousZero
        };

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                source,
            },
        );
        Ok(aligned_size)
    }

    pub fn map_anonymous_or_file(
        &mut self,
        hint_vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        if hint_vaddr == 0 {
            let target_va = self.reserve_va_range(size_bytes)?;
            self.map_range_with_data_inner(target_va, size_bytes, init_data, prot, false)?;
            Ok(target_va)
        } else {
            if (hint_vaddr & 0xFFF) != 0 {
                return Err(KernReturn::InvalidArgument);
            }
            self.map_range_with_data_inner(hint_vaddr, size_bytes, init_data, prot, true)?;
            Ok(hint_vaddr)
        }
    }

    /// Maps an anonymous zero-filled VMA lazily (`0` physical frames up front!), supporting
    /// `PROT_NONE` reservations (`dyld` dylib span reservation) and `MAP_FIXED` sub-range overwrite!
    /// Implements `_kernelrpc_mach_vm_allocate_trap` (`#10`) and `_kernelrpc_mach_vm_map_trap` (`#15`)
    /// with support for `anywhere`, `fixed_overwrite`, exact non-overwrite fixed allocation, and `align_mask`.
    pub fn map_mach_vm_anonymous_lazy(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        fixed_overwrite: bool,
        size_bytes: usize,
        align_mask: u64,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let end = page_va
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            if fixed_overwrite {
                self.unmap_range(page_va, aligned_size)?;
            } else {
                self.check_no_overlap(page_va, aligned_size)?;
            }
            page_va
        } else if addr_hint != 0
            && (addr_hint & align_mask.max(0xFFF)) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, align_mask)?
        };

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

    pub fn map_mmap_anonymous_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = if fixed_overwrite {
            if addr_hint == 0 || (addr_hint & 0xFFF) != 0 {
                return Err(KernReturn::InvalidArgument);
            }
            let end = addr_hint
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            self.unmap_range(addr_hint, aligned_size)?;
            addr_hint
        } else if addr_hint != 0 && (addr_hint & 0xFFF) == 0 && self.check_no_overlap(addr_hint, aligned_size).is_ok() {
            addr_hint
        } else {
            self.reserve_va_range(aligned_size)?
        };

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

    /// Maps a file-backed VMA lazily (`0` physical frames up front!), supporting `MAP_FIXED` sub-range
    /// splitting/overwrite, BSS zero-fill beyond `valid_bytes`, `MAP_PRIVATE` CoW on write, and
    /// cross-`CR3` read-only frame sharing via `GLOBAL_FILE_PAGE_CACHE`!
    pub fn map_mmap_file_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = if fixed_overwrite {
            if addr_hint == 0 || (addr_hint & 0xFFF) != 0 {
                return Err(KernReturn::InvalidArgument);
            }
            let end = addr_hint
                .checked_add(aligned_size as u64)
                .ok_or(KernReturn::InvalidAddress)?;
            if end > USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            self.unmap_range(addr_hint, aligned_size)?;
            addr_hint
        } else if addr_hint != 0 && (addr_hint & 0xFFF) == 0 && self.check_no_overlap(addr_hint, aligned_size).is_ok() {
            addr_hint
        } else {
            self.reserve_va_range(aligned_size)?
        };

        let avail_in_file = source.file_len().saturating_sub(file_offset);
        let clamped_valid = valid_bytes.min(avail_in_file).min(aligned_size as u64);

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                source: VmaSource::LazyFile {
                    source,
                    file_offset,
                    valid_bytes: clamped_valid,
                },
            },
        );
        Ok(target_va)
    }

    pub fn map_ool_readonly(&mut self, data: Arc<Vec<u8>>) -> Result<u64, KernReturn> {
        if data.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size = data.len();
        let aligned_size = align_up_page(size);
        let vaddr = self.reserve_va_range(aligned_size)?;

        if self.uses_hardware_pmap() {
            let pages = aligned_size / PAGE_SIZE;
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                let chunk_start = i * PAGE_SIZE;
                let chunk_end = (chunk_start + PAGE_SIZE).min(size);
                self.pmap_mode
                    .copy_to_mapped_vaddr(va, &data[chunk_start..chunk_end])
                    .map_err(|_| KernReturn::Failure)?;
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            let pages = aligned_size / PAGE_SIZE;
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                let mut page_buf = [0u8; PAGE_SIZE];
                let chunk_start = i * PAGE_SIZE;
                if chunk_start < size {
                    let take = (size - chunk_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[chunk_start..chunk_start + take]);
                }
                self.resident
                    .insert(va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size,
                prot: VmProt::RO,
                source: VmaSource::StaticBuffer {
                    data,
                    data_offset: 0,
                },
            },
        );
        Ok(vaddr)
    }

    pub fn alloc_user_rw_buffer(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = align_up_page(size_bytes);
        let vaddr = self.reserve_va_range(aligned_size)?;
        let pages = aligned_size / PAGE_SIZE;

        if self.uses_hardware_pmap() {
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), PagePerms::USER_RW)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                self.resident.insert(va, ResidentPage::ExclusiveHw(frame));
            }
        } else {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.resident
                    .insert(va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
            }
        }

        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot: VmProt::RW,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(vaddr)
    }

    pub fn acquire_ool_input(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
    ) -> Result<Arc<Vec<u8>>, KernReturn> {
        if let Some(vma) = self.find_vma_containing(vaddr) {
            let offset = (vaddr - vma.start_vaddr) as usize;
            if offset.saturating_add(size_bytes) <= vma.unaligned_len {
                if let VmaSource::StaticBuffer {
                    ref data,
                    data_offset,
                } = vma.source
                {
                    if data_offset == 0 && offset == 0 && size_bytes == data.len() {
                        return Ok(Arc::clone(data));
                    }
                    let s = data_offset + offset;
                    if s + size_bytes <= data.len() {
                        return Ok(Arc::new(data[s..s + size_bytes].to_vec()));
                    }
                }
            }
        }
        let bytes = self.read_user_bytes(vaddr, size_bytes)?;
        Ok(Arc::new(bytes))
    }

    /// Materializes `page_va` (and splits CoW if `for_write == true`), returning `Ok(())` when the
    /// page is resident and mapped with the required access permissions.
    fn ensure_page_resident(&mut self, page_va: u64, for_write: bool) -> Result<(), KernReturn> {
        let Some(vma) = self.find_vma_containing(page_va).cloned() else {
            return Err(KernReturn::InvalidAddress);
        };
        if vma.prot.is_none() {
            return Err(KernReturn::ProtectionFailure);
        }
        if for_write && !vma.prot.writable {
            return Err(KernReturn::ProtectionFailure);
        }
        if !for_write && !vma.prot.readable && !vma.prot.executable {
            return Err(KernReturn::ProtectionFailure);
        }

        let is_hw = self.uses_hardware_pmap();
        let perms = vma.prot.to_page_perms()?;

        // Case 1: Already resident — check if a CoW write split is needed!
        if let Some(existing) = self.resident.get(&page_va) {
            match existing {
                ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let mut orig = [0u8; PAGE_SIZE];
                        KERNEL_PMAP
                            .copy_from_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + frame.phys_addr(),
                                &mut orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        KERNEL_PMAP
                            .copy_to_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + priv_frame.phys_addr(),
                                &orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        if self
                            .pmap_mode
                            .map_4k(page_va, priv_frame.phys_addr(), perms)
                            .is_err()
                        {
                            dealloc_frame(priv_frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                        self.cow_faults_resolved += 1;
                    } else if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        // Re-install hardware PTE after `PROT_NONE -> PROT_READ` `mprotect`!
                        self.pmap_mode
                            .map_4k(page_va, frame.phys_addr(), vma.prot.to_readonly_cow_perms())
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::SimulatedShared {
                    bytes,
                    cow_writable,
                } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let priv_copy = Box::new(**bytes);
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedPrivate(priv_copy));
                        self.cow_faults_resolved += 1;
                    }
                    return Ok(());
                }
                ResidentPage::ExclusiveHw(frame) => {
                    if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        self.pmap_mode
                            .map_4k(page_va, frame.phys_addr(), perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::ExternalPhys { phys_addr, .. } => {
                    if is_hw && self.pmap_mode.translate(page_va).is_none() {
                        self.pmap_mode
                            .map_4k(page_va, *phys_addr, perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    return Ok(());
                }
                ResidentPage::SimulatedPrivate(_) => return Ok(()),
            }
        }

        // Case 2: Not yet resident — fault in from `vma.source`!
        let rel_off = page_va - vma.start_vaddr;
        match vma.source {
            VmaSource::AnonymousZero => {
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                } else {
                    self.resident.insert(
                        page_va,
                        ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                    );
                }
                self.demand_faults_resolved += 1;
                Ok(())
            }
            VmaSource::StaticBuffer { data, data_offset } => {
                let mut page_buf = [0u8; PAGE_SIZE];
                let start = data_offset.saturating_add(rel_off as usize);
                if start < data.len() {
                    let take = (data.len() - start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&data[start..start + take]);
                }
                if is_hw {
                    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                    KERNEL_PMAP
                        .copy_to_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + frame.phys_addr(),
                            &page_buf,
                        )
                        .map_err(|_| KernReturn::Failure)?;
                    if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                } else {
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
                }
                self.demand_faults_resolved += 1;
                Ok(())
            }
            VmaSource::LazyFile {
                source,
                file_offset,
                valid_bytes,
            } => {
                // Pure BSS tail page beyond `valid_bytes`: fault as anonymous zero page!
                if rel_off >= valid_bytes {
                    if is_hw {
                        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        if self.pmap_mode.map_4k(page_va, frame.phys_addr(), perms).is_err() {
                            dealloc_frame(frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    } else {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])),
                        );
                    }
                    self.demand_faults_resolved += 1;
                    return Ok(());
                }

                let valid_in_page = ((valid_bytes - rel_off) as usize).min(PAGE_SIZE);
                let file_page_off = file_offset + rel_off;

                if is_hw {
                    let sh_frame =
                        fetch_or_populate_hw_page_cache(&source, file_page_off, valid_in_page)?;
                    if for_write {
                        // Immediate private writable CoW copy of the cached file page
                        let mut orig = [0u8; PAGE_SIZE];
                        KERNEL_PMAP
                            .copy_from_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + sh_frame.phys_addr(),
                                &mut orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        let priv_frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        KERNEL_PMAP
                            .copy_to_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + priv_frame.phys_addr(),
                                &orig,
                            )
                            .map_err(|_| KernReturn::Failure)?;
                        if self
                            .pmap_mode
                            .map_4k(page_va, priv_frame.phys_addr(), perms)
                            .is_err()
                        {
                            dealloc_frame(priv_frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident
                            .insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                        self.cow_faults_resolved += 1;
                    } else {
                        // Share the cached `SharedCowFrame` read-only across all `CR3`s!
                        let hw_perms = vma.prot.to_readonly_cow_perms();
                        self.pmap_mode
                            .map_4k(page_va, sh_frame.phys_addr(), hw_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        self.resident.insert(
                            page_va,
                            ResidentPage::SharedHw {
                                frame: sh_frame,
                                cow_writable: vma.prot.writable,
                            },
                        );
                    }
                } else {
                    let sh_bytes =
                        fetch_or_populate_sim_page_cache(&source, file_page_off, valid_in_page)?;
                    if for_write {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedPrivate(Box::new(*sh_bytes)),
                        );
                        self.cow_faults_resolved += 1;
                    } else {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SimulatedShared {
                                bytes: sh_bytes,
                                cow_writable: vma.prot.writable,
                            },
                        );
                    }
                }
                self.file_faults_resolved += 1;
                self.demand_faults_resolved += 1;
                Ok(())
            }
            VmaSource::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                ..
            } => {
                let idx = base_index + ((rel_off as usize) / PAGE_SIZE);
                let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                if is_hw {
                    self.pmap_mode
                        .map_4k(page_va, pa, perms)
                        .map_err(|_| KernReturn::ResourceShortage)?;
                }
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys {
                        phys_addr: pa,
                        writable,
                    },
                );
                Ok(())
            }
        }
    }

    pub fn write_user_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<(), KernReturn> {
        if data.is_empty() {
            let page_va = vaddr & !0xFFFu64;
            let Some(vma) = self.find_vma_containing(page_va) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            return Ok(());
        }

        let end_va = vaddr
            .checked_add(data.len() as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        // Pre-validate that every page in `[vaddr, end_va)` belongs to a writable VMA (and within unaligned_len if single-VMA)
        let first_page = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        let mut p = first_page;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            p += PAGE_SIZE as u64;
        }

        let is_hw = self.uses_hardware_pmap();
        let mut written = 0usize;
        while written < data.len() {
            let cur_va = vaddr + (written as u64);
            let page_va = cur_va & !0xFFFu64;
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (data.len() - written).min(PAGE_SIZE - page_off);

            self.ensure_page_resident(page_va, true)?;
            if is_hw {
                self.pmap_mode
                    .copy_to_mapped_vaddr(cur_va, &data[written..written + chunk])
                    .map_err(|_| KernReturn::ProtectionFailure)?;
            } else if let Some(ResidentPage::SimulatedPrivate(ref mut buf)) =
                self.resident.get_mut(&page_va)
            {
                buf[page_off..page_off + chunk].copy_from_slice(&data[written..written + chunk]);
            } else {
                return Err(KernReturn::ProtectionFailure);
            }
            written += chunk;
        }
        Ok(())
    }

    /// Reads `len` bytes from user virtual space `[vaddr .. vaddr + len)`, transparently faulting
    /// any lazy `AnonymousZero` or `LazyFile` pages and spanning adjacent VMAs cleanly!
    pub fn read_user_bytes(&mut self, vaddr: u64, len: usize) -> Result<Vec<u8>, KernReturn> {
        if len == 0 {
            if self.find_vma_containing(vaddr & !0xFFFu64).is_none() {
                return Err(KernReturn::InvalidAddress);
            }
            return Ok(Vec::new());
        }
        let end_va = vaddr
            .checked_add(len as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let first_page = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        let mut p = first_page;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if vma.prot.is_none() {
                return Err(KernReturn::ProtectionFailure);
            }
            p += PAGE_SIZE as u64;
        }

        let is_hw = self.uses_hardware_pmap();
        let mut out = vec![0u8; len];
        let mut copied = 0usize;
        while copied < len {
            let cur_va = vaddr + (copied as u64);
            let page_va = cur_va & !0xFFFu64;
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (len - copied).min(PAGE_SIZE - page_off);

            self.ensure_page_resident(page_va, false)?;
            if is_hw {
                self.pmap_mode
                    .copy_from_mapped_vaddr(cur_va, &mut out[copied..copied + chunk])
                    .map_err(|_| KernReturn::InvalidAddress)?;
            } else {
                match self.resident.get(&page_va) {
                    Some(ResidentPage::SimulatedPrivate(buf)) => {
                        out[copied..copied + chunk]
                            .copy_from_slice(&buf[page_off..page_off + chunk]);
                    }
                    Some(ResidentPage::SimulatedShared { bytes, .. }) => {
                        out[copied..copied + chunk]
                            .copy_from_slice(&bytes[page_off..page_off + chunk]);
                    }
                    _ => return Err(KernReturn::InvalidAddress),
                }
            }
            copied += chunk;
        }
        Ok(out)
    }

    pub fn read_user_cstring(&mut self, vaddr: u64, max_len: usize) -> Result<String, KernReturn> {
        if vaddr >= USER_CANONICAL_LIMIT || max_len == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let mut raw = Vec::new();
        let mut cur_va = vaddr;
        while raw.len() < max_len {
            let page_off = (cur_va & 0xFFFu64) as usize;
            let rem_in_page = PAGE_SIZE - page_off;
            let take = (max_len - raw.len()).min(rem_in_page);
            let chunk = self.read_user_bytes(cur_va, take)?;
            if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                raw.extend_from_slice(&chunk[..nul_pos]);
                let s = core::str::from_utf8(&raw).map_err(|_| KernReturn::InvalidArgument)?;
                return Ok(String::from(s));
            }
            raw.extend_from_slice(&chunk);
            cur_va = cur_va
                .checked_add(take as u64)
                .ok_or(KernReturn::InvalidAddress)?;
        }
        Err(KernReturn::InvalidArgument)
    }

    pub fn map_driver_shared_pages(
        &mut self,
        phys_addrs: Vec<u64>,
        writable: bool,
    ) -> Result<(u64, usize), KernReturn> {
        if phys_addrs.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size_bytes = phys_addrs.len() * PAGE_SIZE;
        let vaddr = self.reserve_va_range(size_bytes)?;
        let perms = if writable {
            PagePerms::USER_RW
        } else {
            PagePerms::USER_RO
        };
        let is_hw = self.uses_hardware_pmap();

        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.pmap_mode
                    .map_4k(va, pa, perms)
                    .map_err(|_| KernReturn::ProtectionFailure)?;
            }
            self.resident.insert(
                va,
                ResidentPage::ExternalPhys {
                    phys_addr: pa,
                    writable,
                },
            );
        }

        let prot = if writable { VmProt::RW } else { VmProt::RO };
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes,
                unaligned_len: size_bytes,
                prot,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::new(phys_addrs),
                    base_index: 0,
                    writable,
                    mapped_in_pmap: is_hw,
                },
            },
        );
        Ok((vaddr, size_bytes))
    }

    pub fn shared_region_info(&self, vaddr: u64) -> Option<(&[u64], bool, bool)> {
        let vma = self.vmas.get(&vaddr)?;
        match &vma.source {
            VmaSource::DriverSharedPhys {
                phys_addrs,
                base_index,
                writable,
                mapped_in_pmap,
            } => {
                let count = vma.size_bytes / PAGE_SIZE;
                let slice = phys_addrs.get(*base_index..*base_index + count)?;
                Some((slice, *writable, *mapped_in_pmap))
            }
            _ => None,
        }
    }

    /// Reserves `[vaddr .. vaddr + size_bytes]` as a lazy Demand-Paged Zero region (`0` physical frames up front!).
    pub fn map_lazy_demand_zero(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        self.check_no_overlap(vaddr, aligned_size)?;
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    /// Maps `template_pages` at `vaddr` initially with hardware `PagePerms::USER_RO`,
    /// while marking logical `vma.prot = VmProt::RW` so a CPL=3 write triggers a `#PF` CoW split!
    pub fn map_hardware_cow(
        &mut self,
        vaddr: u64,
        template_pages: Vec<Arc<SharedCowFrame>>,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || template_pages.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = template_pages.len() * PAGE_SIZE;
        self.check_no_overlap(vaddr, aligned_size)?;
        let is_hw = self.uses_hardware_pmap();
        for (i, sh) in template_pages.into_iter().enumerate() {
            let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.pmap_mode
                    .map_4k(va, sh.phys_addr(), PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
            }
            self.resident.insert(
                va,
                ResidentPage::SharedHw {
                    frame: sh,
                    cow_writable: true,
                },
            );
        }
        self.vmas.insert(
            vaddr,
            VmaArea {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                unaligned_len: aligned_size,
                prot: VmProt::RW,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(aligned_size)
    }

    /// Resolves live `#PF` (`Vector 14`) hardware page faults for `AnonymousZero`, `LazyFile`, and `CoW` VMAs!
    pub fn handle_page_fault(&mut self, fault_va: u64, error_code: u64) -> bool {
        if !self.uses_hardware_pmap() {
            return false;
        }
        let page_va = fault_va & !0xFFFu64;
        let Some(vma) = self.find_vma_containing(page_va) else {
            return false;
        };
        if vma.prot.is_none() {
            return false;
        }
        let is_write = (error_code & 0x2) != 0;
        let is_ifetch = (error_code & 0x10) != 0;
        if is_write && !vma.prot.writable {
            return false;
        }
        if is_ifetch && !vma.prot.executable {
            return false;
        }
        self.ensure_page_resident(page_va, is_write).is_ok()
    }

    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`) in `O(resident pages)`:
    /// - Preserves all lazy `LazyFile` and `AnonymousZero` VMAs without faulting untouched pages.
    /// - Converts writable `ExclusiveHw` frames into zero-copy `SharedCowFrame`s mapped read-only in BOTH parent & child!
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
        let mut child = Self::new_isolated_cr3()?;
        child.next_vaddr = self.next_vaddr;
        child.vmas = self.vmas.clone();

        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            let Some(vma) = self.find_vma_containing(page_va).cloned() else {
                continue;
            };
            let entry = self.resident.remove(&page_va).unwrap();
            match entry {
                ResidentPage::ExclusiveHw(frame) => {
                    let sh = SharedCowFrame::from_owned_frame(frame);
                    let cow_w = vma.prot.writable;
                    let ro_perms = vma.prot.to_readonly_cow_perms();
                    if !vma.prot.is_none() {
                        self.pmap_mode
                            .map_4k(page_va, sh.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        child
                            .pmap_mode
                            .map_4k(page_va, sh.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    self.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: Arc::clone(&sh),
                            cow_writable: cow_w,
                        },
                    );
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: sh,
                            cow_writable: cow_w,
                        },
                    );
                }
                ResidentPage::SharedHw {
                    frame,
                    cow_writable,
                } => {
                    let ro_perms = vma.prot.to_readonly_cow_perms();
                    if !vma.prot.is_none() {
                        child
                            .pmap_mode
                            .map_4k(page_va, frame.phys_addr(), ro_perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    child.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame: Arc::clone(&frame),
                            cow_writable,
                        },
                    );
                    self.resident.insert(
                        page_va,
                        ResidentPage::SharedHw {
                            frame,
                            cow_writable,
                        },
                    );
                }
                ResidentPage::ExternalPhys {
                    phys_addr,
                    writable,
                } => {
                    if !vma.prot.is_none() {
                        let perms = vma.prot.to_page_perms()?;
                        child
                            .pmap_mode
                            .map_4k(page_va, phys_addr, perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                    }
                    child.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys {
                            phys_addr,
                            writable,
                        },
                    );
                    self.resident.insert(
                        page_va,
                        ResidentPage::ExternalPhys {
                            phys_addr,
                            writable,
                        },
                    );
                }
                other => {
                    self.resident.insert(page_va, other);
                }
            }
        }
        Ok(child)
    }

    /// Clears all user-space VMAs and PTE mappings in place for `execve` (`#59`),
    /// preserving the `TaskVmSpace` and its hardware `CR3` `UserPmap` root!
    pub fn reset_for_execve(&mut self) {
        self.vmas.clear();
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            if let Some(entry) = self.resident.remove(&page_va) {
                self.release_resident_page_entry(page_va, entry);
            }
        }
        self.next_vaddr = USER_TASK_VM_ALLOC_BASE;
        self.demand_faults_resolved = 0;
        self.cow_faults_resolved = 0;
        self.file_faults_resolved = 0;
    }

    /// Updates hardware PTE & logical permissions of `[vaddr .. vaddr + align_up(size_bytes, 4096))` (`mprotect` `#74`),
    /// splitting straddling VMAs at both boundaries and strictly enforcing `W^X`!
    pub fn mprotect_region(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let new_perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        if self.find_vma_containing(vaddr).is_none() {
            return Err(KernReturn::InvalidAddress);
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        let vma_keys: Vec<u64> = self
            .vmas
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        if vma_keys.is_empty() {
            return Err(KernReturn::InvalidAddress);
        }
        for k in vma_keys {
            if let Some(vma) = self.vmas.get_mut(&k) {
                vma.prot = prot;
            }
        }

        let is_hw = self.uses_hardware_pmap();
        let res_keys: Vec<u64> = self
            .resident
            .range(vaddr..end_va)
            .map(|(&k, _)| k)
            .collect();
        for page_va in res_keys {
            if let Some(entry) = self.resident.get_mut(&page_va) {
                match entry {
                    ResidentPage::SharedHw {
                        frame,
                        cow_writable,
                    } => {
                        *cow_writable = prot.writable;
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, frame.phys_addr(), prot.to_readonly_cow_perms())
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::SimulatedShared { cow_writable, .. } => {
                        *cow_writable = prot.writable;
                    }
                    ResidentPage::ExclusiveHw(frame) => {
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, frame.phys_addr(), new_perms)
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::ExternalPhys { phys_addr, .. } => {
                        if is_hw {
                            if prot.is_none() {
                                let _ = self.pmap_mode.unmap_4k(page_va);
                            } else {
                                self.pmap_mode
                                    .map_4k(page_va, *phys_addr, new_perms)
                                    .map_err(|_| KernReturn::ProtectionFailure)?;
                            }
                        }
                    }
                    ResidentPage::SimulatedPrivate(_) => {}
                }
            }
        }
        Ok(())
    }
}

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        self.vmas.clear();
        let page_vas: Vec<u64> = self.resident.keys().copied().collect();
        for page_va in page_vas {
            if let Some(entry) = self.resident.remove(&page_va) {
                self.release_resident_page_entry(page_va, entry);
            }
        }
    }
}

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    pub ipc: IrqSpinLock<crate::IpcSpace>,
    pub vm: IrqSpinLock<TaskVmSpace>,
    single_user_null_bootstrap: core::sync::atomic::AtomicBool,
    dyld_all_image_info: IrqSpinLock<(u64, u64)>,
}

impl MachTaskContext {
    pub fn new(pid: u32, uid: u32, use_hardware_pmap: bool) -> Arc<Self> {
        Self::new_with_slot(pid, uid, use_hardware_pmap, 0)
    }

    pub fn new_with_slot(pid: u32, uid: u32, use_hardware_pmap: bool, slot: u64) -> Arc<Self> {
        Arc::new(Self {
            pid,
            uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(TaskVmSpace::with_slot(use_hardware_pmap, slot)),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
        })
    }

    pub fn new_isolated_cr3(pid: u32, uid: u32) -> Result<Arc<Self>, KernReturn> {
        let vm = TaskVmSpace::new_isolated_cr3()?;
        Ok(Arc::new(Self {
            pid,
            uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(vm),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(false),
            dyld_all_image_info: IrqSpinLock::new((0, 0)),
        }))
    }

    pub fn fork_cow_from(&self, child_pid: u32) -> Result<Arc<Self>, KernReturn> {
        let child_vm = self.vm.lock().fork_cow_isolated_cr3()?;
        let su = self.is_single_user_null_bootstrap();
        let di = *self.dyld_all_image_info.lock();
        Ok(Arc::new(Self {
            pid: child_pid,
            uid: self.uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(child_pid)),
            vm: IrqSpinLock::new(child_vm),
            single_user_null_bootstrap: core::sync::atomic::AtomicBool::new(su),
            dyld_all_image_info: IrqSpinLock::new(di),
        }))
    }

    #[inline]
    pub fn set_single_user_null_bootstrap(&self, enabled: bool) {
        self.single_user_null_bootstrap
            .store(enabled, Ordering::Release);
    }

    #[inline]
    pub fn is_single_user_null_bootstrap(&self) -> bool {
        self.single_user_null_bootstrap.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_dyld_all_image_info(&self, addr: u64, size: u64) {
        *self.dyld_all_image_info.lock() = (addr, size);
    }

    #[inline]
    pub fn dyld_all_image_info(&self) -> (u64, u64) {
        *self.dyld_all_image_info.lock()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemFileSource {
        cid: u64,
        bytes: Vec<u8>,
        reads: AtomicU64,
    }

    impl FilePageSource for MemFileSource {
        fn cache_id(&self) -> u64 {
            self.cid
        }
        fn file_len(&self) -> u64 {
            self.bytes.len() as u64
        }
        fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let off = file_offset as usize;
            if off >= self.bytes.len() {
                return Ok(0);
            }
            let take = (self.bytes.len() - off).min(dst.len());
            dst[..take].copy_from_slice(&self.bytes[off..off + take]);
            Ok(take)
        }
    }

    #[test]
    fn test_vma_interval_splitting_map_fixed_mprotect_munmap_and_page_cache() {
        let cid = alloc_file_page_cache_id();
        let mut raw_file = vec![0u8; 6000]; // 1 full page (4096B) + 1904B partial second page
        raw_file[0..8].copy_from_slice(b"__TEXT00");
        raw_file[4096..4104].copy_from_slice(b"__DATA00");
        raw_file[5992..6000].copy_from_slice(b"TAIL_END");
        let src: Arc<dyn FilePageSource> = Arc::new(MemFileSource {
            cid,
            bytes: raw_file,
            reads: AtomicU64::new(0),
        });

        let mut vm1 = TaskVmSpace::new(false);
        // 1. Reserve 5-page (20 KiB) span as PROT_NONE (dyld pattern!)
        let base = vm1
            .map_mmap_anonymous_lazy(0, false, 5 * PAGE_SIZE, VmProt::NONE)
            .unwrap();
        assert_eq!(vm1.vma_count(), 1);
        assert_eq!(vm1.resident_page_count(), 0);
        // PROT_NONE access must fail with ProtectionFailure!
        assert_eq!(
            vm1.read_user_bytes(base, 8),
            Err(KernReturn::ProtectionFailure)
        );

        // 2. MAP_FIXED __TEXT at [base, base + 4096) RX from file_off=0
        vm1.map_mmap_file_lazy(base, true, PAGE_SIZE, VmProt::RX, Arc::clone(&src), 0, 4096)
            .unwrap();
        // 3. MAP_FIXED __DATA at [base + 4096, base + 3*4096) RW with valid_bytes=1904 and BSS tail (8192 - 1904 = 6288B)!
        vm1.map_mmap_file_lazy(
            base + 4096,
            true,
            2 * PAGE_SIZE,
            VmProt::RW,
            Arc::clone(&src),
            4096,
            1904,
        )
        .unwrap();
        // VMAs are now: [base..+4K RX], [base+4K..+12K RW], [base+12K..+20K PROT_NONE]!
        assert_eq!(vm1.vma_count(), 3);
        assert_eq!(vm1.resident_page_count(), 0);

        // 4. Read spanning __TEXT -> __DATA boundary (multi-VMA auto-fault!)
        let cross = vm1.read_user_bytes(base + 4092, 12).unwrap();
        assert_eq!(&cross[0..4], &[0, 0, 0, 0]);
        assert_eq!(&cross[4..12], b"__DATA00");
        // Verify partial tail + BSS zeroing on page 1 and pure BSS page 2!
        assert_eq!(&vm1.read_user_bytes(base + 4096 + 1896, 16).unwrap(), b"TAIL_END\0\0\0\0\0\0\0\0");
        assert_eq!(&vm1.read_user_bytes(base + 8192, 8).unwrap(), &[0u8; 8]);

        // 5. Private CoW write to __DATA page 1 must NOT pollute PageCache for a second process `vm2`!
        vm1.write_user_bytes(base + 4096, b"PRIV_MOD").unwrap();
        assert_eq!(vm1.cow_faults_resolved, 1);

        let mut vm2 = TaskVmSpace::new(false);
        let (_, hits_before, _) = global_page_cache_stats();
        let b2 = vm2
            .map_mmap_file_lazy(0, false, PAGE_SIZE, VmProt::RO, Arc::clone(&src), 4096, 1904)
            .unwrap();
        assert_eq!(&vm2.read_user_bytes(b2, 8).unwrap(), b"__DATA00");
        let (_, hits_after, _) = global_page_cache_stats();
        assert_eq!(hits_after, hits_before + 1, "second process must hit GLOBAL_FILE_PAGE_CACHE!");

        // 6. Sub-range mprotect (`RW -> RO`, like `__DATA_CONST` hardening!) and sub-range munmap!
        vm1.mprotect_region(base + 4096, PAGE_SIZE, VmProt::RO)
            .unwrap();
        assert_eq!(
            vm1.write_user_bytes(base + 4096, b"FAIL"),
            Err(KernReturn::ProtectionFailure)
        );
        // Second page of __DATA (`base + 8192`) remains RW!
        vm1.write_user_bytes(base + 8192, b"BSS_OK!!").unwrap();
        assert_eq!(&vm1.read_user_bytes(base + 8192, 8).unwrap(), b"BSS_OK!!");

        vm1.unmap_range(base + 4096, PAGE_SIZE).unwrap();
        assert_eq!(
            vm1.read_user_bytes(base + 4096, 4),
            Err(KernReturn::InvalidAddress)
        );
        assert_eq!(&vm1.read_user_bytes(base, 8).unwrap(), b"__TEXT00");
    }
}

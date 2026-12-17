#![forbid(unsafe_code)]

//! Demand-Paged `FilePageSource`, `VmProt` (`MAP_JIT` `RWX`), `SharedCowFrame`,
//! Permanent `IMMUTABLE_RO_FRAME_POOL` (`PTE_BORROWED_RO` `Bit 9`),
//! Pinned Second-Chance Clock-LRU `SharedFilePageCache` & VMA Descriptors.

use super::*;
use core::sync::atomic::AtomicBool;


mod page_cache;
pub(in crate::vm) use self::page_cache::{
    CachedClusterSlot, CachedPageEntry, PageCacheKey, PopulatedClusterInput,
    GLOBAL_FILE_PAGE_CACHE,
};
pub(crate) use self::page_cache::{
    align_up_page, record_global_cow_fault, record_global_demand_fault,
    record_global_file_fault, ResidentPage, VmaArea, VmaSource,
};
pub use self::page_cache::{
    global_page_cache_stats, global_vm_fault_stats, invalidate_global_page_cache_file,
    is_global_page_cached, read_cached_hw_page_slice, trim_global_page_cache_to,
};

static NEXT_FILE_CACHE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_EAGER_MMAP_PREFAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static GLOBAL_EAGER_MMAP_CALLS: AtomicU64 = AtomicU64::new(0);
static GLOBAL_EAGER_MMAP_PTES: AtomicU64 = AtomicU64::new(0);

static IMMUTABLE_RO_HW_POOL: IrqSpinLock<Vec<PhysFrame>> = IrqSpinLock::new(Vec::new());
static IMMUTABLE_RO_SIM_POOL: IrqSpinLock<BTreeMap<u64, Arc<[u8; PAGE_SIZE]>>> =
    IrqSpinLock::new(BTreeMap::new());
static IMMUTABLE_RO_TOTAL_FRAMES: AtomicU64 = AtomicU64::new(0);
static NEXT_IMMUTABLE_SIM_PA: AtomicU64 = AtomicU64::new(0x0000_5000_0000_0000);

pub fn alloc_file_page_cache_id() -> u64 {
    NEXT_FILE_CACHE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Returns total permanent 4 KiB immutable read-only frames retained in `IMMUTABLE_RO_FRAME_POOL`
/// (`<= MAX_IMMUTABLE_RO_CACHE_FRAMES = 32,768` / `128 MiB`).
#[inline]
pub fn immutable_ro_frame_pool_count() -> usize {
    IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Acquire) as usize
}

pub fn set_global_eager_mmap_cached_prefault(enabled: bool) {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.store(enabled, Ordering::Release);
}

#[inline]
pub fn is_global_eager_mmap_cached_prefault_enabled() -> bool {
    GLOBAL_EAGER_MMAP_PREFAULT_ENABLED.load(Ordering::Acquire)
}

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

/// Demand-paged file backing trait implemented by `RamFs`, `HfsPlusVolume`, and `ApfsStreamingVolume` inodes.
pub trait FilePageSource: Send + Sync {
    fn cache_id(&self) -> u64;
    fn file_len(&self) -> u64;
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn>;
    fn is_immutable_backing(&self) -> bool {
        true
    }
}

/// Mach / POSIX VM protection flags (`VM_PROT_NONE = 0`, `VM_PROT_READ = 1`, `VM_PROT_WRITE = 2`, `VM_PROT_EXECUTE = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmProt {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl VmProt {
    pub const NONE: Self = Self { readable: false, writable: false, executable: false };
    pub const RO: Self = Self { readable: true, writable: false, executable: false };
    pub const RW: Self = Self { readable: true, writable: true, executable: false };
    pub const RX: Self = Self { readable: true, writable: false, executable: true };
    pub const RWX: Self = Self { readable: true, writable: true, executable: true };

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
        Self::from_mach_prot_for_jit(prot, false)
    }

    pub const fn from_mach_prot_for_jit(prot: i32, is_jit: bool) -> Result<Self, KernReturn> {
        let readable = (prot & 0x01) != 0;
        let writable = (prot & 0x02) != 0;
        let executable = (prot & 0x04) != 0;
        if writable && executable && !is_jit {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(Self { readable, writable, executable })
    }

    pub const fn to_page_perms(self) -> Result<PagePerms, KernReturn> {
        self.to_page_perms_allow_jit(false)
    }

    pub const fn to_page_perms_allow_jit(self, is_jit: bool) -> Result<PagePerms, KernReturn> {
        if self.writable && self.executable && !is_jit {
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
    HostSimulated(Arc<SimPmap>),
    SharedKernelPmap,
    IsolatedCr3(Arc<UserPmap>),
}

impl VmPmapMode {
    #[inline]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::HostSimulated(_))
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        match self {
            Self::HostSimulated(_) => 0,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        }
    }

    pub(crate) fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                let _ = sim.unmap_4k(vaddr);
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    pub(crate) fn map_4k_user_jit(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits_allow_user_jit(true)?;
                let _ = sim.unmap_4k(vaddr);
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_user_jit(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k_user_jit(vaddr, phys_addr, perms),
        }
    }

    #[inline]
    pub(crate) fn map_4k_for_vma(
        &self,
        vaddr: u64,
        phys_addr: u64,
        perms: PagePerms,
        is_jit: bool,
    ) -> Result<(), HalError> {
        if is_jit && perms.writable && perms.executable {
            self.map_4k_user_jit(vaddr, phys_addr, perms)
        } else {
            self.map_4k(vaddr, phys_addr, perms)
        }
    }

    pub(crate) fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                let _ = sim.unmap_range_4k_no_shootdown(start_vaddr, phys_addrs.len());
                Ok(())
            }
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_slice(start_vaddr, phys_addrs, perms),
        }
    }

    pub(crate) fn map_4k_borrowed_ro_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<usize, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
            Self::IsolatedCr3(up) => up.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms),
        }
    }

    #[inline]
    pub(crate) fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated(sim) => sim.translate_borrowed_ro_4k(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.translate_borrowed_ro_4k(vaddr),
            Self::IsolatedCr3(up) => up.translate_borrowed_ro_4k(vaddr),
        }
    }

    #[inline]
    pub(crate) fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        match self {
            Self::HostSimulated(sim) => sim.unmapped_prefix_len(start_vaddr, max_pages),
            Self::SharedKernelPmap => KERNEL_PMAP.unmapped_prefix_len(start_vaddr, max_pages),
            Self::IsolatedCr3(up) => up.unmapped_prefix_len(start_vaddr, max_pages),
        }
    }

    pub(crate) fn unmap_range_4k_no_shootdown(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        match self {
            Self::HostSimulated(sim) => sim.unmap_range_4k_no_shootdown(start_vaddr, page_count),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_range_4k_no_flush(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.unmap_range_4k_no_shootdown(start_vaddr, page_count),
        }
    }

    pub(crate) fn update_borrowed_ro_range_no_shootdown(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        match self {
            Self::HostSimulated(sim) => sim.update_borrowed_ro_range_no_shootdown(start_vaddr, page_count, unmap, ro_perms),
            Self::SharedKernelPmap => KERNEL_PMAP.update_borrowed_ro_range_no_flush(start_vaddr, page_count, unmap, ro_perms),
            Self::IsolatedCr3(up) => up.update_borrowed_ro_range_no_shootdown(start_vaddr, page_count, unmap, ro_perms),
        }
    }

    pub(super) fn set_perms_4k_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(sim) => {
                let _ = perms.to_pte_bits()?;
                match sim.set_perms_4k(vaddr, perms) {
                    Ok(()) | Err(HalError::NotMapped) => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_no_flush(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_no_shootdown(vaddr, perms),
        }
    }

    pub(crate) fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<bool, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
            Self::SharedKernelPmap => KERNEL_PMAP.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
            Self::IsolatedCr3(up) => up.set_perms_4k_user_jit_no_shootdown(vaddr, perms),
        }
    }

    pub(super) fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated(sim) => sim.unmap_4k(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k_no_flush(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k_no_shootdown(vaddr),
        }
    }

    pub(super) fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        match self {
            Self::HostSimulated(_) => {}
            Self::SharedKernelPmap => KERNEL_PMAP.shootdown_tlb_range(start_vaddr, page_count),
            Self::IsolatedCr3(up) => up.shootdown_tlb_range(start_vaddr, page_count),
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated(sim) => sim.translate(vaddr),
            Self::SharedKernelPmap => KERNEL_PMAP.translate(vaddr),
            Self::IsolatedCr3(up) => up.translate(vaddr),
        }
    }

    pub(crate) fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(_) => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    pub(crate) fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated(_) => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_to_mapped_vaddr(vaddr, src),
            Self::IsolatedCr3(up) => up.copy_to_mapped_vaddr(vaddr, src),
        }
    }
}

pub(super) fn alloc_populated_phys_frame(init_bytes: &[u8]) -> Result<PhysFrame, KernReturn> {
    if init_bytes.len() > PAGE_SIZE {
        return Err(KernReturn::InvalidArgument);
    }
    let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
    let pa = frame.phys_addr();
    if !init_bytes.is_empty()
        && rxnu_hal::mm::copy_to_phys(pa, init_bytes).is_err()
        && KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, init_bytes)
            .is_err()
    {
        dealloc_frame(frame);
        return Err(KernReturn::Failure);
    }
    Ok(frame)
}

fn try_promote_hw_frame_to_immutable_pool(frame: PhysFrame) -> Result<u64, PhysFrame> {
    let mut pool = IMMUTABLE_RO_HW_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= MAX_IMMUTABLE_RO_CACHE_FRAMES {
        return Err(frame);
    }
    let pa = frame.phys_addr();
    pool.push(frame);
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Ok(pa)
}

fn try_promote_sim_bytes_to_immutable_pool(bytes: &Arc<[u8; PAGE_SIZE]>) -> Option<u64> {
    let mut pool = IMMUTABLE_RO_SIM_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= MAX_IMMUTABLE_RO_CACHE_FRAMES {
        return None;
    }
    let sim_pa = NEXT_IMMUTABLE_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
    pool.insert(sim_pa, Arc::clone(bytes));
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Some(sim_pa)
}

#[inline]
pub(super) fn copy_from_immutable_sim_frame(sim_pa: u64, in_page_off: usize, dst: &mut [u8]) -> bool {
    let pool = IMMUTABLE_RO_SIM_POOL.lock();
    let Some(bytes) = pool.get(&(sim_pa & !0xFFFu64)) else {
        return false;
    };
    dst.copy_from_slice(&bytes[in_page_off..in_page_off + dst.len()]);
    true
}

pub(super) fn clone_immutable_sim_frame_box(sim_pa: u64) -> Option<Box<[u8; PAGE_SIZE]>> {
    let pool = IMMUTABLE_RO_SIM_POOL.lock();
    let bytes = pool.get(&(sim_pa & !0xFFFu64))?;
    Some(Box::new(**bytes))
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VMAs and fallback cache entries.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        Ok(Self::from_owned_frame(alloc_populated_phys_frame(init_bytes)?))
    }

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

#![forbid(unsafe_code)]

//! Per-Task Virtual Memory Space (`TaskVmSpace`) — Stage M22..Phase LVII Interval-Splitting VMA Engine:
//! 1. Independent per-process 4-level `CR3` hardware page tables (`UserPmap`) OR shared kernel `Pmap`.
//! 2. Interval-splitting VMA tree (`BTreeMap<u64, VmaArea>`) supporting `PROT_NONE` address reservations,
//!    `MAP_FIXED` sub-range carving/overwrite (`dyld4` 6-segment dylib loader), `MAP_JIT` (`VmProt::RWX`),
//!    `VM_MAKE_TAG` `user_tag: u8` preservation (`leaks` / `vmmap` / `top`), sub-range `mprotect`,
//!    zero-copy shared `MemoryEntry` sub-range splitting, and sub-range `munmap`.
//! 3. Zero-`BTreeMap` `PTE_BORROWED_RO` (`Bit 9`) Cross-Process Immutable Page-Cache Frame Sharing with
//!    `32`-page (`128 KiB`) clustered `#PF` read-ahead, `64`-page (`256 KiB`) eager `mmap` PTE installation,
//!    automatic BSS tail zero-fill, `MAP_PRIVATE` Copy-on-Write (`CoW`), and Pinned Clock-LRU `GLOBAL_FILE_PAGE_CACHE`.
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
    alloc_frame, alloc_frames_batch, dealloc_frame, dealloc_frames_batch, PagePerms, PhysFrame,
    SimPmap, UserPmap, KERNEL_PMAP, PAGE_SIZE,
};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_hal::HalError;

pub mod consts;
mod cache;
mod cluster_fault;
mod fault_io;
mod task_ctx;
mod mmap_ops;
mod vma_query;

pub use cache::*;
pub use cluster_fault::*;
pub use consts::*;
pub use task_ctx::*;
use cache::{align_up_page, ResidentPage, VmaArea, VmaSource};

/// Extended VMA metadata returned for `MIG 4815` (`mach_vm_region_recurse`) and `MIG 4816` (`mach_vm_region`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmRegionQueryInfo {
    pub start_vaddr: u64,
    pub size_bytes: u64,
    pub prot: VmProt,
    pub user_tag: u8,
    pub is_shared: bool,
    pub file_offset: u64,
    pub resident_pages: u32,
}

/// Manages a user task's Mach VM allocations, interval-splitting VMAs, lazy file `mmap`s, CoW pages, and driver grants.
pub struct TaskVmSpace {
    pub(in crate::vm) next_vaddr: u64,
    pub(in crate::vm) pmap_mode: VmPmapMode,
    pub(in crate::vm) eager_cached_prefault: bool,
    pub(in crate::vm) vmas: BTreeMap<u64, VmaArea>,
    pub(in crate::vm) vma_behaviors: BTreeMap<u64, i32>,
    pub(in crate::vm) last_vma_start: AtomicU64,
    pub(in crate::vm) resident: BTreeMap<u64, ResidentPage>,
    pub(in crate::vm) borrowed_ro_pages: usize,
    pub(in crate::vm) deferred_tlb_frames: Vec<PhysFrame>,
    pub(in crate::vm) deferred_tlb_unmaps: u32,
    pub(in crate::vm) deferred_tlb_min_va: u64,
    pub(in crate::vm) deferred_tlb_max_va: u64,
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
                VmPmapMode::HostSimulated(Arc::new(SimPmap::new()))
            },
            eager_cached_prefault: is_global_eager_mmap_cached_prefault_enabled(),
            vmas: BTreeMap::new(),
            vma_behaviors: BTreeMap::new(),
            last_vma_start: AtomicU64::new(0),
            resident: BTreeMap::new(),
            borrowed_ro_pages: 0,
            deferred_tlb_frames: Vec::new(),
            deferred_tlb_unmaps: 0,
            deferred_tlb_min_va: u64::MAX,
            deferred_tlb_max_va: 0,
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
            eager_cached_prefault: is_global_eager_mmap_cached_prefault_enabled(),
            vmas: BTreeMap::new(),
            vma_behaviors: BTreeMap::new(),
            last_vma_start: AtomicU64::new(0),
            resident: BTreeMap::new(),
            borrowed_ro_pages: 0,
            deferred_tlb_frames: Vec::new(),
            deferred_tlb_unmaps: 0,
            deferred_tlb_min_va: u64::MAX,
            deferred_tlb_max_va: 0,
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
        })
    }

    /// Issues one batched remote TLB shootdown covering all quarantined private unmaps and returns
    /// their physical frames to `FRAME_ALLOCATOR` under a single lock acquisition.
    pub fn flush_deferred_tlb_shootdown(&mut self) {
        if self.deferred_tlb_unmaps == 0 && self.deferred_tlb_frames.is_empty() {
            return;
        }
        if self.deferred_tlb_min_va <= self.deferred_tlb_max_va {
            let pages = (((self.deferred_tlb_max_va - self.deferred_tlb_min_va)
                / (PAGE_SIZE as u64))
                + 1) as usize;
            self.pmap_mode
                .shootdown_tlb_range(self.deferred_tlb_min_va, pages);
        }
        dealloc_frames_batch(&mut self.deferred_tlb_frames);
        self.deferred_tlb_unmaps = 0;
        self.deferred_tlb_min_va = u64::MAX;
        self.deferred_tlb_max_va = 0;
    }

    #[inline]
    pub(in crate::vm) fn flush_deferred_tlb_if_overlaps(&mut self, start_va: u64, size_bytes: usize) {
        if self.deferred_tlb_unmaps == 0 || size_bytes == 0 {
            return;
        }
        let end_va = start_va.saturating_add(size_bytes as u64);
        let q_end = self.deferred_tlb_max_va.saturating_add(PAGE_SIZE as u64);
        if start_va < q_end && end_va > self.deferred_tlb_min_va {
            self.flush_deferred_tlb_shootdown();
        }
    }

    #[inline]
    pub fn set_eager_cached_prefault(&mut self, enabled: bool) {
        self.eager_cached_prefault = enabled;
    }

    #[inline]
    pub const fn eager_cached_prefault(&self) -> bool {
        self.eager_cached_prefault
    }

    pub fn set_use_hardware_pmap(&mut self, enabled: bool) {
        if enabled {
            if matches!(self.pmap_mode, VmPmapMode::HostSimulated(_)) {
                self.pmap_mode = VmPmapMode::SharedKernelPmap;
            }
        } else {
            self.pmap_mode = VmPmapMode::HostSimulated(Arc::new(SimPmap::new()));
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

    /// Total resident 4 KiB pages mapped into this task (`resident.len() + borrowed_ro_pages`).
    #[inline]
    pub fn resident_page_count(&self) -> usize {
        self.resident.len() + self.borrowed_ro_pages
    }

    /// Counts actual entries in `self.resident` within `[start_va, start_va + size_bytes)` in
    /// `O(resident_in_range)` via `BTreeMap::range(start_va..end_va).count()`, avoiding sparse
    /// `512 MiB` `MALLOC_NANO` virtual span inflation in `top` and `leaks`.
    pub fn count_resident_pages_in_range(&self, start_va: u64, size_bytes: usize) -> u32 {
        if size_bytes == 0 {
            return 0;
        }
        let aligned_start = start_va & !0xFFFu64;
        let end_va = aligned_start.saturating_add(align_up_page(size_bytes) as u64);
        if end_va <= aligned_start {
            return 0;
        }
        self.resident
            .range(aligned_start..end_va)
            .count()
            .min(u32::MAX as usize) as u32
    }

    /// Bounded non-zero mapped footprint fallback (in 4 KiB pages) when a live task's VMAs have not
    /// yet faulted physical pages into `self.resident`, capping each VMA at `8` pages (`32 KiB`)
    /// so sparse `512 MiB` `MALLOC_NANO` reservations never inflate `TASK_VM_INFO`.
    pub fn mapped_footprint_fallback_pages(&self) -> u64 {
        let mut pages = 0u64;
        for vma in self.vmas.values() {
            if !vma.prot.is_none() {
                pages = pages.saturating_add(((vma.size_bytes / PAGE_SIZE) as u64).clamp(1, 8));
            }
        }
        pages.clamp(16, 128)
    }

    /// Number of per-page entries stored in `self.resident` (`0` for untouched `PTE_BORROWED_RO` pages!).
    #[inline]
    pub fn resident_btree_entry_count(&self) -> usize {
        self.resident.len()
    }

    /// Number of active zero-`BTreeMap` `PTE_BORROWED_RO` (`Bit 9`) pages mapped in this task's `pmap`.
    #[inline]
    pub fn borrowed_ro_page_count(&self) -> usize {
        self.borrowed_ro_pages
    }

    #[inline]
    pub fn translate_borrowed_ro_vaddr(&self, vaddr: u64) -> Option<u64> {
        self.pmap_mode.translate_borrowed_ro_4k(vaddr)
    }

    #[inline]
    pub(crate) fn inc_demand_fault(&mut self) {
        self.demand_faults_resolved += 1;
        cache::record_global_demand_fault();
    }

    #[inline]
    pub(crate) fn inc_cow_fault(&mut self) {
        self.cow_faults_resolved += 1;
        cache::record_global_cow_fault();
    }

    #[inline]
    pub(crate) fn inc_file_fault(&mut self) {
        self.file_faults_resolved += 1;
        cache::record_global_file_fault();
    }

    #[inline]
    pub fn translate_vaddr(&self, vaddr: u64) -> Option<u64> {
        self.pmap_mode.translate(vaddr)
    }

    /// Returns a canonical physical or shared-backing identity for `(vaddr)` across processes (`ulock` shared keys).
    pub fn shared_backing_key(&self, vaddr: u64) -> Option<u64> {
        if let Some(pa) = self.pmap_mode.translate(vaddr) {
            return Some(pa);
        }
        let page_va = vaddr & !0xFFFu64;
        let page_off = vaddr & 0xFFFu64;
        let base_id = match self.resident.get(&page_va)? {
            cache::ResidentPage::ExclusiveHw(f) => f.phys_addr(),
            cache::ResidentPage::SharedHw { frame, .. } => frame.phys_addr(),
            cache::ResidentPage::ExternalPhys { phys_addr, .. } => *phys_addr,
            cache::ResidentPage::SimulatedPrivate(b) => (b.as_ptr() as usize) as u64,
            cache::ResidentPage::SimulatedShared { bytes, .. } => (bytes.as_ptr() as usize) as u64,
            cache::ResidentPage::SimulatedSharedRw(arc) => (Arc::as_ptr(arc) as usize) as u64,
        };
        Some(base_id.wrapping_add(page_off))
    }

    /// Materializes a lazy shared/anonymous page if needed and returns its canonical physical/shared identity (`ulock` shared keys).
    pub fn ensure_shared_backing_key(&mut self, vaddr: u64) -> Option<u64> {
        if let Some(pa) = self.shared_backing_key(vaddr) {
            return Some(pa);
        }
        let page_va = vaddr & !0xFFFu64;
        let (prot, is_jit) = {
            let vma = self.find_vma_containing(page_va)?;
            if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                return None;
            }
            (vma.prot, vma.is_jit)
        };
        let _ = self.ensure_page_resident_with_prot(page_va, prot, is_jit, false).ok()?;
        self.shared_backing_key(vaddr)
    }

    /// Exports `(vaddr, phys_addr, perms)` of all hardware-mapped pages in this `TaskVmSpace`.
    pub fn export_physical_mappings(&self) -> Vec<(u64, u64, PagePerms)> {
        let mut out = Vec::new();
        if !self.uses_hardware_pmap() {
            return out;
        }
        for vma in self.vmas.values() {
            let Ok(perms) = vma.prot.to_page_perms_allow_jit(vma.is_jit) else {
                continue;
            };
            let pages = vma.size_bytes / PAGE_SIZE;
            for i in 0..pages {
                let va = vma.start_vaddr + (i as u64) * (PAGE_SIZE as u64);
                if let Some(pa) = self.pmap_mode.translate(va) {
                    let is_ro_cow = self.pmap_mode.translate_borrowed_ro_4k(va).is_some()
                        || matches!(self.resident.get(&va), Some(ResidentPage::SharedHw { .. }));
                    let eff_perms = if is_ro_cow {
                        vma.prot.to_readonly_cow_perms()
                    } else {
                        perms
                    };
                    out.push((va, pa & !0xFFFu64, eff_perms));
                }
            }
        }
        out
    }
}

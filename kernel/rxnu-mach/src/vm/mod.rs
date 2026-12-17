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
    alloc_frame, dealloc_frame, PagePerms, PhysFrame, SimPmap, UserPmap, KERNEL_PMAP, PAGE_SIZE,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::HalError;

pub mod consts;
mod cache;
mod cluster_fault;
mod fault_io;
mod task_ctx;
mod mmap_ops;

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
    next_vaddr: u64,
    pmap_mode: VmPmapMode,
    eager_cached_prefault: bool,
    vmas: BTreeMap<u64, VmaArea>,
    resident: BTreeMap<u64, ResidentPage>,
    borrowed_ro_pages: usize,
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
            resident: BTreeMap::new(),
            borrowed_ro_pages: 0,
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
            resident: BTreeMap::new(),
            borrowed_ro_pages: 0,
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
            file_faults_resolved: 0,
        })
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

    fn install_mirrored_run(
        &mut self,
        run_start_va: u64,
        run_pas: Vec<u64>,
        run_perms: PagePerms,
    ) -> Result<(), KernReturn> {
        let is_hw = self.uses_hardware_pmap();
        self.pmap_mode
            .map_4k_slice(run_start_va, &run_pas, run_perms)
            .map_err(|_| KernReturn::ResourceShortage)?;
        let mut sim_pages = if is_hw {
            Vec::new()
        } else {
            Vec::with_capacity(run_pas.len())
        };
        for (i, &pa) in run_pas.iter().enumerate() {
            let page_va = run_start_va + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys {
                        phys_addr: pa,
                        writable: run_perms.writable,
                    },
                );
            } else {
                let sp = fault_io::lookup_or_create_sim_driver_page(pa);
                self.resident
                    .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
                sim_pages.push(sp);
            }
        }
        let run_bytes = run_pas.len() * PAGE_SIZE;
        let prot = VmProt {
            readable: true,
            writable: run_perms.writable,
            executable: run_perms.executable,
        };
        self.vmas.insert(
            run_start_va,
            VmaArea {
                start_vaddr: run_start_va,
                size_bytes: run_bytes,
                unaligned_len: run_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs: Arc::new(run_pas),
                    base_index: 0,
                    writable: run_perms.writable,
                    mapped_in_pmap: is_hw,
                    keep_alive_frames: None,
                    sim_rw_pages: if is_hw { None } else { Some(Arc::new(sim_pages)) },
                },
            },
        );
        Ok(())
    }

    pub fn mirror_shared_phys_mappings(
        &mut self,
        pages: &[(u64, u64, PagePerms)],
    ) -> Result<(), KernReturn> {
        if matches!(self.pmap_mode, VmPmapMode::SharedKernelPmap) {
            return Ok(());
        }
        let mut cur_run: Option<(u64, PagePerms, Vec<u64>)> = None;
        for &(raw_va, raw_pa, perms) in pages {
            let va = raw_va & !0xFFFu64;
            let pa = raw_pa & !0xFFFu64;
            if self.find_vma_containing(va).is_some() {
                continue;
            }
            if let Some((start_va, run_perms, ref mut pas)) = cur_run {
                let run_end_va = start_va + (pas.len() as u64) * (PAGE_SIZE as u64);
                if va >= start_va && va < run_end_va {
                    continue;
                }
                if va == run_end_va && perms == run_perms {
                    pas.push(pa);
                    continue;
                }
                let (flush_va, flush_perms, flush_pas) = cur_run.take().unwrap();
                self.install_mirrored_run(flush_va, flush_pas, flush_perms)?;
                if self.find_vma_containing(va).is_some() {
                    continue;
                }
            }
            cur_run = Some((va, perms, vec![pa]));
        }
        if let Some((flush_va, flush_perms, flush_pas)) = cur_run {
            self.install_mirrored_run(flush_va, flush_pas, flush_perms)?;
        }
        Ok(())
    }

    pub(super) fn find_vma_containing(&self, vaddr: u64) -> Option<&VmaArea> {
        let (_, vma) = self.vmas.range(..=vaddr).next_back()?;
        if vaddr < vma.end_vaddr() {
            Some(vma)
        } else {
            None
        }
    }

    pub fn query_vm_region(&self, query_addr: u64) -> Option<(u64, u64, VmProt)> {
        if let Some(vma) = self.find_vma_containing(query_addr) {
            return Some((vma.start_vaddr, vma.size_bytes as u64, vma.prot));
        }
        let (_, next_vma) = self.vmas.range(query_addr..).next()?;
        Some((
            next_vma.start_vaddr,
            next_vma.size_bytes as u64,
            next_vma.prot,
        ))
    }

    /// Queries full VMA metadata (`user_tag`, `is_shared`, `file_offset`, and real `resident_pages`)
    /// for the region containing or immediately following `query_addr` (`MIG 4815` / `MIG 4816`).
    pub fn query_vm_region_info(&self, query_addr: u64) -> Option<VmRegionQueryInfo> {
        let vma = if let Some(v) = self.find_vma_containing(query_addr) {
            v
        } else {
            self.vmas.range(query_addr..).next()?.1
        };
        let (is_shared, file_offset) = match vma.source {
            VmaSource::DriverSharedPhys { base_index, .. } => {
                (true, (base_index as u64) * (PAGE_SIZE as u64))
            }
            VmaSource::LazyFile { file_offset, .. } => (false, file_offset),
            VmaSource::StaticBuffer { data_offset, .. } => (false, data_offset as u64),
            VmaSource::AnonymousZero => (false, 0),
        };
        let resident_pages = if vma.prot.is_none() {
            0
        } else {
            self.count_resident_pages_in_range(vma.start_vaddr, vma.size_bytes)
        };
        Some(VmRegionQueryInfo {
            start_vaddr: vma.start_vaddr,
            size_bytes: vma.size_bytes as u64,
            prot: vma.prot,
            user_tag: vma.user_tag,
            is_shared,
            file_offset,
            resident_pages,
        })
    }

    /// Sets `user_tag` (`VM_MAKE_TAG(tag)` -> `(flags >> 24) & 0xff`) on the VMA containing `vaddr`.
    pub fn set_vma_user_tag(&mut self, vaddr: u64, user_tag: u8) -> bool {
        let page_va = vaddr & !0xFFFu64;
        if let Some((_, vma)) = self.vmas.range_mut(..=page_va).next_back() {
            if page_va < vma.end_vaddr() {
                vma.user_tag = user_tag;
                return true;
            }
        }
        false
    }

    /// Returns `user_tag` of the VMA containing `vaddr`, if mapped.
    pub fn vma_user_tag(&self, vaddr: u64) -> Option<u8> {
        self.find_vma_containing(vaddr & !0xFFFu64).map(|v| v.user_tag)
    }

    #[inline]
    pub fn is_jit_vaddr(&self, vaddr: u64) -> bool {
        self.find_vma_containing(vaddr)
            .map(|v| v.is_jit)
            .unwrap_or(false)
    }

    #[inline]
    fn normalize_align_mask(align_mask: u64) -> u64 {
        if align_mask <= 0xFFF {
            0xFFFu64
        } else {
            (align_mask.saturating_add(1))
                .next_power_of_two()
                .saturating_sub(1)
                .max(0xFFF)
        }
    }

    pub fn reserve_va_range_aligned(
        &mut self,
        size_bytes: usize,
        align_mask: u64,
    ) -> Result<u64, KernReturn> {
        let aligned = align_up_page(size_bytes.max(PAGE_SIZE));
        let eff_mask = Self::normalize_align_mask(align_mask);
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

    #[inline]
    pub(super) fn reserve_va_range(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        self.reserve_va_range_aligned(size_bytes, 0xFFF)
    }

    fn resolve_mmap_target_va(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        aligned_size: usize,
    ) -> Result<u64, KernReturn> {
        if fixed_overwrite {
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
            Ok(addr_hint)
        } else if addr_hint != 0
            && (addr_hint & 0xFFF) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            Ok(addr_hint)
        } else {
            self.reserve_va_range(aligned_size)
        }
    }

    pub(super) fn check_no_overlap(&self, vaddr: u64, aligned_size: usize) -> Result<(), KernReturn> {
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

    pub(super) fn split_vma_at(&mut self, split_va: u64) {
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
                is_jit: orig.is_jit,
                user_tag: orig.user_tag,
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
                is_jit: orig.is_jit,
                user_tag: orig.user_tag,
                source: right_src,
            },
        );
    }
}

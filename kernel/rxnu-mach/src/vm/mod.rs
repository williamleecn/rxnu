//! Per-Task Virtual Memory Space (`TaskVmSpace`) — Stage M22..Wave 12 Interval-Splitting VMA Engine:
//! 1. Independent per-process 4-level `CR3` hardware page tables (`UserPmap`) OR shared kernel `Pmap`.
//! 2. Interval-splitting VMA tree (`BTreeMap<u64, VmaArea>`) supporting `PROT_NONE` address reservations,
//!    `MAP_FIXED` sub-range carving/overwrite (`dyld4` 6-segment dylib loader), `MAP_JIT` (`VmProt::RWX`),
//!    sub-range `mprotect`, zero-copy shared `MemoryEntry` sub-range splitting, and sub-range `munmap`.
//! 3. Lazy File-Backed `#PF` Demand Paging (`FilePageSource`) with `16`-page (`64 KiB`) clustered read-ahead,
//!    automatic BSS tail zero-fill, `MAP_PRIVATE` Copy-on-Write (`CoW`), Pinned Second-Chance Clock-LRU
//!    `GLOBAL_FILE_PAGE_CACHE`, and `4,096`-page (`16 MiB`) batched eager `mmap` PTE installation.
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

pub mod consts;
mod cache;
mod cluster_fault;
mod fault_io;
mod task_ctx;

pub use cache::*;
pub use consts::*;
pub use task_ctx::*;
use cache::{align_up_page, ResidentPage, VmaArea, VmaSource};

/// Manages a user task's Mach VM allocations, interval-splitting VMAs, lazy file `mmap`s, CoW pages, and driver grants.
pub struct TaskVmSpace {
    next_vaddr: u64,
    pmap_mode: VmPmapMode,
    eager_cached_prefault: bool,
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
            eager_cached_prefault: is_global_eager_mmap_cached_prefault_enabled(),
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
            eager_cached_prefault: is_global_eager_mmap_cached_prefault_enabled(),
            vmas: BTreeMap::new(),
            resident: BTreeMap::new(),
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
                    out.push((va, pa & !0xFFFu64, perms));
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
        let mut sim_pages = if is_hw { Vec::new() } else { Vec::with_capacity(run_pas.len()) };
        for (i, &pa) in run_pas.iter().enumerate() {
            let page_va = run_start_va + (i as u64) * (PAGE_SIZE as u64);
            if is_hw {
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys { phys_addr: pa, writable: run_perms.writable },
                );
            } else {
                let sp = fault_io::lookup_or_create_sim_driver_page(pa);
                self.resident.insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(&sp)));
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

    /// Mirrors shared physical pages into this `TaskVmSpace`, coalescing contiguous `(va, perms)` runs
    /// into single `DriverSharedPhys` VMAs mapped via batched `map_4k_slice`!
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
        if vaddr < vma.end_vaddr() { Some(vma) } else { None }
    }

    /// Queries the first VMA whose `[start_vaddr, end_vaddr)` has `end_vaddr > query_addr`.
    pub fn query_vm_region(&self, query_addr: u64) -> Option<(u64, u64, VmProt)> {
        if let Some(vma) = self.find_vma_containing(query_addr) {
            return Some((vma.start_vaddr, vma.size_bytes as u64, vma.prot));
        }
        let (_, next_vma) = self.vmas.range(query_addr..).next()?;
        Some((next_vma.start_vaddr, next_vma.size_bytes as u64, next_vma.prot))
    }

    /// Returns `true` if `vaddr` lies within a `MAP_JIT` VMA (`vma.is_jit == true`).
    #[inline]
    pub fn is_jit_vaddr(&self, vaddr: u64) -> bool {
        self.find_vma_containing(vaddr).map(|v| v.is_jit).unwrap_or(false)
    }

    #[inline]
    fn normalize_align_mask(align_mask: u64) -> u64 {
        if align_mask <= 0xFFF {
            0xFFFu64
        } else {
            (align_mask.saturating_add(1)).next_power_of_two().saturating_sub(1).max(0xFFF)
        }
    }

    /// Finds a non-overlapping canonical user virtual address range of `size_bytes` satisfying `(addr & eff_mask) == 0`.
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
            let end = cand.checked_add(aligned as u64).ok_or(KernReturn::NoSpace)?;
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
            let end = addr_hint.checked_add(aligned_size as u64).ok_or(KernReturn::InvalidAddress)?;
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
        let end = vaddr.checked_add(aligned_size as u64).ok_or(KernReturn::InvalidAddress)?;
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
                source: right_src,
            },
        );
    }

    pub(super) fn release_resident_page_no_shootdown(&self, page_va: u64, entry: ResidentPage) -> bool {
        let unmapped =
            self.uses_hardware_pmap() && self.pmap_mode.unmap_4k_no_shootdown(page_va).is_ok();
        if let ResidentPage::ExclusiveHw(frame) = entry {
            dealloc_frame(frame);
        }
        unmapped
    }

    /// Unmaps `[vaddr .. vaddr + align_up(size_bytes, 4096))`, splitting straddling VMAs and batching TLB shootdown.
    pub fn unmap_range(&mut self, vaddr: u64, size_bytes: usize) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = align_up_page(size_bytes);
        let end_va = vaddr.checked_add(aligned_size as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        self.split_vma_at(vaddr);
        self.split_vma_at(end_va);

        let vma_keys: Vec<u64> = self.vmas.range(vaddr..end_va).map(|(&k, _)| k).collect();
        for k in vma_keys {
            self.vmas.remove(&k);
        }

        let res_keys: Vec<u64> = self.resident.range(vaddr..end_va).map(|(&k, _)| k).collect();
        let mut min_unmapped_va: Option<u64> = None;
        let mut max_unmapped_va: u64 = 0;
        for page_va in res_keys {
            if let Some(entry) = self.resident.remove(&page_va) {
                if self.release_resident_page_no_shootdown(page_va, entry) {
                    min_unmapped_va = Some(min_unmapped_va.map_or(page_va, |m| m.min(page_va)));
                    max_unmapped_va = max_unmapped_va.max(page_va);
                }
            }
        }
        if let Some(min_va) = min_unmapped_va {
            let page_count = (((max_unmapped_va - min_va) / (PAGE_SIZE as u64)) + 1) as usize;
            self.pmap_mode.shootdown_tlb_range(min_va, page_count);
        }
        Ok(())
    }

    pub fn unmap_region(&mut self, vaddr: u64) -> Result<(), KernReturn> {
        let page_va = vaddr & !0xFFFu64;
        let Some(vma) = self.find_vma_containing(page_va) else {
            return Err(KernReturn::InvalidAddress);
        };
        let (start, sz) = (vma.start_vaddr, vma.size_bytes);
        self.unmap_range(start, sz)
    }

    pub fn map_fixed_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        self.map_range_with_data_inner(vaddr, size_bytes, init_data, prot, false)
    }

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
                || vaddr.checked_add(aligned_size as u64).map_or(true, |e| e > USER_CANONICAL_LIMIT)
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
            let src_start = i * PAGE_SIZE;
            if is_hw {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let pa = frame.phys_addr();
                if !prot.is_none() && self.pmap_mode.map_4k(page_va, pa, perms).is_err() {
                    dealloc_frame(frame);
                    return Err(KernReturn::ResourceShortage);
                }
                if src_start < init_data.len() {
                    let take = (init_data.len() - src_start).min(PAGE_SIZE);
                    let slice = &init_data[src_start..src_start + take];
                    if rxnu_hal::mm::copy_to_phys(pa, slice).is_err()
                        && KERNEL_PMAP
                            .copy_to_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa,
                                slice,
                            )
                            .is_err()
                    {
                        return Err(KernReturn::Failure);
                    }
                }
                self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
            } else {
                let mut page_buf = [0u8; PAGE_SIZE];
                if src_start < init_data.len() {
                    let take = (init_data.len() - src_start).min(PAGE_SIZE);
                    page_buf[..take].copy_from_slice(&init_data[src_start..src_start + take]);
                }
                self.resident
                    .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
            }
        }

        let source = if !is_hw && !prot.writable {
            let mut full = vec![0u8; aligned_size];
            full[..init_data.len()].copy_from_slice(init_data);
            VmaSource::StaticBuffer { data: Arc::new(full), data_offset: 0 }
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
                is_jit: false,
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
        let eff_mask = Self::normalize_align_mask(align_mask);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let end = page_va.checked_add(aligned_size as u64).ok_or(KernReturn::InvalidAddress)?;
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
            && (addr_hint & eff_mask) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, eff_mask)?
        };

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                source: VmaSource::AnonymousZero,
            },
        );
        Ok(target_va)
    }

    fn map_mmap_anonymous_lazy_inner(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        is_jit: bool,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms_allow_jit(is_jit)?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;
        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit,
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
        self.map_mmap_anonymous_lazy_inner(addr_hint, fixed_overwrite, size_bytes, prot, false)
    }

    /// Maps a lazy anonymous `MAP_JIT` (`0x0800`) VMA (`0` upfront frames for `512 MiB..2 GiB` JSC
    /// `FixedVMPool` / WebAssembly arenas!), permitting `VmProt::RWX` both at `mmap` time and via `mprotect_region_raw`.
    pub fn map_mmap_anonymous_jit_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        self.map_mmap_anonymous_lazy_inner(addr_hint, fixed_overwrite, size_bytes, prot, true)
    }

    fn flush_eager_hw_run(
        &mut self,
        run_start: u64,
        run_pas: &mut Vec<u64>,
        run_frames: &mut Vec<(u64, Arc<SharedCowFrame>)>,
        hw_perms: PagePerms,
        cow_writable: bool,
    ) -> u64 {
        let mut count = 0u64;
        if !run_pas.is_empty()
            && self.pmap_mode.map_4k_slice(run_start, run_pas, hw_perms).is_ok()
        {
            for (va, frame) in run_frames.drain(..) {
                self.resident
                    .insert(va, ResidentPage::SharedHw { frame, cow_writable });
                count += 1;
            }
        } else {
            run_frames.clear();
        }
        run_pas.clear();
        count
    }

    /// Maps a file-backed VMA lazily (`0` newly allocated physical frames up front!), supporting
    /// `MAP_FIXED` sub-range splitting/overwrite, BSS zero-fill beyond `valid_bytes`, `MAP_PRIVATE`
    /// CoW on write, cross-`CR3` read-only frame sharing via `GLOBAL_FILE_PAGE_CACHE`, and batched
    /// `map_4k_slice` eager installation of up to `4,096` (`16 MiB`) already-cached `SharedCowFrame`s!
    #[allow(clippy::too_many_arguments)]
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
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;

        let cid = source.cache_id();
        let avail_in_file = source.file_len().saturating_sub(file_offset);
        let clamped_valid = valid_bytes.min(avail_in_file).min(aligned_size as u64);

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                source: VmaSource::LazyFile { source, file_offset, valid_bytes: clamped_valid },
            },
        );

        if self.eager_cached_prefault && !prot.is_none() && cid != 0 && clamped_valid > 0 {
            let mut installed = 0u64;
            if self.uses_hardware_pmap() {
                let hw_perms = prot.to_readonly_cow_perms();
                let cached = cache::collect_cached_hw_frames_for_mmap(
                    cid,
                    file_offset,
                    clamped_valid,
                    MAX_EAGER_PREFAULT_CACHED_PAGES,
                );
                let mut run_start = 0u64;
                let mut run_pas: Vec<u64> = Vec::new();
                let mut run_frames: Vec<(u64, Arc<SharedCowFrame>)> = Vec::new();
                for (rel_off, sh_frame) in cached {
                    let page_va = target_va + rel_off;
                    let pa = sh_frame.phys_addr();
                    if !run_pas.is_empty()
                        && page_va == run_start + (run_pas.len() as u64) * (PAGE_SIZE as u64)
                    {
                        run_pas.push(pa);
                        run_frames.push((page_va, sh_frame));
                    } else {
                        installed += self.flush_eager_hw_run(
                            run_start,
                            &mut run_pas,
                            &mut run_frames,
                            hw_perms,
                            prot.writable,
                        );
                        run_start = page_va;
                        run_pas.push(pa);
                        run_frames.push((page_va, sh_frame));
                    }
                }
                installed += self.flush_eager_hw_run(
                    run_start,
                    &mut run_pas,
                    &mut run_frames,
                    hw_perms,
                    prot.writable,
                );
            } else {
                for (rel_off, sh_bytes) in cache::collect_cached_sim_pages_for_mmap(
                    cid,
                    file_offset,
                    clamped_valid,
                    MAX_EAGER_PREFAULT_CACHED_PAGES,
                ) {
                    self.resident.insert(
                        target_va + rel_off,
                        ResidentPage::SimulatedShared {
                            bytes: sh_bytes,
                            cow_writable: prot.writable,
                        },
                    );
                    installed += 1;
                }
            }
            cache::record_eager_mmap_prefault(installed);
        }

        Ok(target_va)
    }

    /// Maps a POSIX `shm_open` / `IOSurface` shared memory region (`MAP_SHARED`) across isolated `CR3`s,
    /// eagerly installing hardware PTEs via `map_4k_slice`!
    #[allow(clippy::too_many_arguments)]
    pub fn map_mmap_shared_shm(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) =
            self.validate_shared_slice_bounds(size_bytes, prot, file_offset, &phys_addrs, &sim_rw_pages)?;
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;
        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }

    /// Maps shared `MachNamedMemoryEntry` / `mach_vm_remap` physical frames honoring `(align_mask + 1)`
    /// power-of-two alignment when `anywhere && align_mask > 0xFFF`, eagerly installing PTEs via `map_4k_slice`!
    #[allow(clippy::too_many_arguments)]
    pub fn map_shared_pages_aligned(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        align_mask: u64,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) =
            self.validate_shared_slice_bounds(size_bytes, prot, file_offset, &phys_addrs, &sim_rw_pages)?;
        let eff_mask = Self::normalize_align_mask(align_mask);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            self.check_no_overlap(page_va, aligned_size)?;
            page_va
        } else if addr_hint != 0
            && (addr_hint & eff_mask) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, eff_mask)?
        };

        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }
}

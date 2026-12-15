//! Per-Task Virtual Memory Space (`TaskVmSpace`) — Stage M22..M51 Interval-Splitting VMA Engine:
//! 1. Independent per-process 4-level `CR3` hardware page tables (`UserPmap`) OR shared kernel `Pmap`.
//! 2. Interval-splitting VMA tree (`BTreeMap<u64, VmaArea>`) supporting `PROT_NONE` address reservations,
//!    `MAP_FIXED` sub-range carving/overwrite (`dyld4` 6-segment dylib loader), sub-range `mprotect`,
//!    and sub-range `munmap` (with POSIX unmapped-hole tolerance).
//! 3. Lazy File-Backed `#PF` Demand Paging (`FilePageSource`) with automatic BSS tail zero-fill
//!    (`filesize < vmsize`), `MAP_PRIVATE` Copy-on-Write (`CoW`), global cross-`CR3` read-only
//!    `SharedFilePageCache` (`GLOBAL_FILE_PAGE_CACHE`), and Stage M51 eager zero-`#PF` cached-frame
//!    PTE installation on `mmap`.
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
mod fault_io;

pub use consts::*;
pub use cache::*;
pub use fault_io::MachTaskContext;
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
            cache::ResidentPage::SimulatedSharedRw(arc) => (alloc::sync::Arc::as_ptr(arc) as usize) as u64,
        };
        Some(base_id.wrapping_add(page_off))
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
                        keep_alive_frames: None,
                        sim_rw_pages: None,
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

    pub(super) fn release_resident_page_no_shootdown(
        &self,
        page_va: u64,
        entry: ResidentPage,
    ) -> bool {
        let unmapped =
            self.uses_hardware_pmap() && self.pmap_mode.unmap_4k_no_shootdown(page_va).is_ok();
        if let ResidentPage::ExclusiveHw(frame) = entry {
            dealloc_frame(frame);
        }
        unmapped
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

    /// Maps a file-backed VMA lazily (`0` newly allocated physical frames up front!), supporting
    /// `MAP_FIXED` sub-range splitting/overwrite, BSS zero-fill beyond `valid_bytes`, `MAP_PRIVATE`
    /// CoW on write, cross-`CR3` read-only frame sharing via `GLOBAL_FILE_PAGE_CACHE`, and Stage M51
    /// eager zero-`#PF` installation of already-cached `SharedCowFrame`s!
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
                source: VmaSource::LazyFile {
                    source,
                    file_offset,
                    valid_bytes: clamped_valid,
                },
            },
        );

        if self.eager_cached_prefault && !prot.is_none() && cid != 0 && clamped_valid > 0 {
            let mut installed = 0u64;
            if self.uses_hardware_pmap() {
                let hw_perms = prot.to_readonly_cow_perms();
                for (rel_off, sh_frame) in cache::collect_cached_hw_frames_for_mmap(
                    cid,
                    file_offset,
                    clamped_valid,
                    MAX_EAGER_PREFAULT_CACHED_PAGES,
                ) {
                    let page_va = target_va + rel_off;
                    if self.pmap_mode.map_4k(page_va, sh_frame.phys_addr(), hw_perms).is_ok() {
                        self.resident.insert(
                            page_va,
                            ResidentPage::SharedHw {
                                frame: sh_frame,
                                cow_writable: prot.writable,
                            },
                        );
                        installed += 1;
                    }
                }
            } else {
                for (rel_off, sh_bytes) in cache::collect_cached_sim_pages_for_mmap(
                    cid,
                    file_offset,
                    clamped_valid,
                    MAX_EAGER_PREFAULT_CACHED_PAGES,
                ) {
                    let page_va = target_va + rel_off;
                    self.resident.insert(
                        page_va,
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

    /// Maps a POSIX `shm_open` / `IOSurface` shared memory region (`MAP_SHARED`) across isolated `CR3`s!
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
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let base_index = (file_offset as usize) / PAGE_SIZE;
        let needed_pages = aligned_size / PAGE_SIZE;
        let avail_pages = if self.uses_hardware_pmap() {
            phys_addrs.len()
        } else {
            sim_rw_pages.as_ref().map(|v| v.len()).unwrap_or(phys_addrs.len())
        };
        if base_index.saturating_add(needed_pages) > avail_pages {
            return Err(KernReturn::InvalidArgument);
        }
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
                source: VmaSource::DriverSharedPhys {
                    phys_addrs,
                    base_index,
                    writable: prot.writable,
                    mapped_in_pmap: false,
                    keep_alive_frames,
                    sim_rw_pages,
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

    /// Maximum Out-of-Line (`MACH_MSG_OOL_DESCRIPTOR`) transfer size (`16 MiB`) preventing kernel heap DoS.
    pub const MAX_OOL_INPUT_BYTES: usize = 16 * 1024 * 1024;

    pub fn acquire_ool_input(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
    ) -> Result<Arc<Vec<u8>>, KernReturn> {
        if size_bytes > Self::MAX_OOL_INPUT_BYTES {
            return Err(KernReturn::ResourceShortage);
        }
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
}

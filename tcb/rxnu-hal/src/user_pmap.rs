//! Per-process isolated 4-level `CR3` page table (`UserPmap`), `PTE_BORROWED_RO` (`Bit 9`)
//! immutable page-cache PTE operations, and host-simulation `SimPmap`.

use super::{
    alloc_frame, dealloc_frame, dealloc_frames_batch, phys_to_virt_ptr, raw_copy_from_pml4,
    raw_copy_to_pml4, raw_map_4k_in_pml4, raw_map_4k_in_pml4_opts, raw_translate_in_pml4,
    raw_unmap_4k_in_pml4, PagePerms, PhysAddr, PhysFrame, VirtAddr, GLOBAL_COMMPAGE_PHYS,
    KERNEL_PMAP, PAGE_SIZE,
};
use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_boot_proto::COMM_PAGE64_BASE_ADDR;

#[path = "pmap_raw_batch.rs"]
mod pmap_raw_batch;
pub(super) use pmap_raw_batch::*;

#[path = "sim_pmap.rs"]
mod sim_pmap;
pub use sim_pmap::SimPmap;

pub(self) const USER_CANONICAL_END: u64 = 0x0000_8000_0000_0000;

fn validate_user_slice(start_vaddr: u64, phys_addrs: &[u64]) -> Result<(), HalError> {
    if (start_vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let span = (phys_addrs.len() as u64)
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(HalError::OutOfBounds)?;
    let end_va = start_vaddr.checked_add(span).ok_or(HalError::OutOfBounds)?;
    if end_va > USER_CANONICAL_END {
        return Err(HalError::OutOfBounds);
    }
    for &pa in phys_addrs {
        if (pa & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
    }
    Ok(())
}

struct UserPmapInner {
    pml4_frame: PhysFrame,
    pt_frames: Vec<PhysFrame>,
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    sim: Option<SimPmap>,
}

/// Independent per-process 4-level `CR3` page table (`UserPmap`).
pub struct UserPmap {
    cr3_phys_cached: u64,
    inner: IrqSpinLock<UserPmapInner>,
}

impl UserPmap {
    pub fn new() -> Result<Self, HalError> {
        let kernel_pml4_pa = KERNEL_PMAP.pml4_phys();
        if kernel_pml4_pa == 0 {
            return Err(HalError::NotInitialized);
        }
        let pml4_frame = alloc_frame()?;
        let user_pml4_pa = pml4_frame.phys_addr();
        unsafe {
            let src_hi = phys_to_virt_ptr(kernel_pml4_pa + 256 * 8) as *const u64;
            let dst_hi = phys_to_virt_ptr(user_pml4_pa + 256 * 8) as *mut u64;
            core::ptr::copy_nonoverlapping(src_hi, dst_hi, 256);
        }
        let mut pt_frames = Vec::new();
        let cp_pa = GLOBAL_COMMPAGE_PHYS.load(Ordering::Acquire);
        if cp_pa != 0 {
            unsafe {
                let _ = raw_map_4k_in_pml4(
                    user_pml4_pa,
                    COMM_PAGE64_BASE_ADDR,
                    cp_pa,
                    PagePerms::USER_RO_COMMPAGE,
                    Some(&mut pt_frames),
                )?;
            }
        }
        Ok(Self {
            cr3_phys_cached: user_pml4_pa,
            inner: IrqSpinLock::new(UserPmapInner {
                pml4_frame,
                pt_frames,
                #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
                sim: None,
            }),
        })
    }

    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    pub fn new_host_simulated() -> Self {
        Self {
            cr3_phys_cached: 0,
            inner: IrqSpinLock::new(UserPmapInner {
                pml4_frame: PhysFrame { phys_addr: 0 },
                pt_frames: Vec::new(),
                sim: Some(SimPmap::new()),
            }),
        }
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.cr3_phys_cached
    }

    #[inline]
    pub fn pt_frame_count(&self) -> usize {
        self.inner.lock().pt_frames.len()
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, replaced) = {
            let mut g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.map_4k(vaddr, phys_addr, perms);
            }
            let pa = g.pml4_frame.phys_addr();
            let rep = unsafe { raw_map_4k_in_pml4(pa, vaddr, phys_addr, perms, Some(&mut g.pt_frames))? };
            (pa, rep)
        };
        if replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        }
        Ok(())
    }

    pub fn map_4k_user_jit(&self, vaddr: VirtAddr, paddr: PhysAddr, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, replaced) = {
            let mut g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.map_4k_user_jit(vaddr, paddr, perms);
            }
            let pa = g.pml4_frame.phys_addr();
            let rep = unsafe { raw_map_4k_in_pml4_opts(pa, vaddr, paddr, perms, true, Some(&mut g.pt_frames))? };
            (pa, rep)
        };
        if replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        }
        Ok(())
    }

    pub fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        if phys_addrs.is_empty() {
            return Ok(());
        }
        validate_user_slice(start_vaddr, phys_addrs)?;
        let (pml4_pa, any_replaced) = {
            let mut g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.map_4k_slice(start_vaddr, phys_addrs, perms);
            }
            let pa = g.pml4_frame.phys_addr();
            let any_rep = unsafe { raw_map_4k_slice_in_pml4(pa, start_vaddr, phys_addrs, perms, Some(&mut g.pt_frames))? };
            (pa, any_rep)
        };
        if any_replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, start_vaddr, phys_addrs.len());
        }
        Ok(())
    }

    pub fn map_4k_borrowed_ro_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<usize, HalError> {
        if phys_addrs.is_empty() {
            return Ok(0);
        }
        validate_user_slice(start_vaddr, phys_addrs)?;
        let (pml4_pa, newly_borrowed, any_replaced) = {
            let mut g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.map_4k_borrowed_ro_slice(start_vaddr, phys_addrs, perms);
            }
            let pa = g.pml4_frame.phys_addr();
            let (newly, rep) = unsafe {
                raw_map_4k_borrowed_ro_slice_in_pml4(pa, start_vaddr, phys_addrs, perms, Some(&mut g.pt_frames))?
            };
            (pa, newly, rep)
        };
        if any_replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, start_vaddr, phys_addrs.len());
        }
        Ok(newly_borrowed)
    }

    pub fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        if vaddr >= USER_CANONICAL_END {
            return None;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            unsafe { raw_translate_borrowed_ro_4k_in_pml4(self.cr3_phys_cached, vaddr) }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            let g = self.inner.lock();
            if let Some(ref sim) = g.sim {
                return sim.translate_borrowed_ro_4k(vaddr);
            }
            unsafe { raw_translate_borrowed_ro_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
        }
    }

    pub fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        if start_vaddr >= USER_CANONICAL_END {
            return 0;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            unsafe { raw_unmapped_prefix_len_in_pml4(self.cr3_phys_cached, start_vaddr, max_pages) }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            let g = self.inner.lock();
            if let Some(ref sim) = g.sim {
                return sim.unmapped_prefix_len(start_vaddr, max_pages);
            }
            unsafe { raw_unmapped_prefix_len_in_pml4(g.pml4_frame.phys_addr(), start_vaddr, max_pages) }
        }
    }

    pub fn unmap_range_4k_no_shootdown(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        if start_vaddr >= USER_CANONICAL_END || page_count == 0 {
            return (0, None);
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.unmap_range_4k_no_shootdown(start_vaddr, page_count);
        }
        unsafe { raw_unmap_range_4k_in_pml4(g.pml4_frame.phys_addr(), start_vaddr, page_count, false) }
    }

    pub fn update_borrowed_ro_range_no_shootdown(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        if start_vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.update_borrowed_ro_range_no_shootdown(start_vaddr, page_count, unmap, ro_perms);
        }
        unsafe { raw_update_borrowed_ro_range_in_pml4(g.pml4_frame.phys_addr(), start_vaddr, page_count, unmap, ro_perms) }
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let pml4_pa = {
            let g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.set_perms_4k(vaddr, perms);
            }
            let pa = g.pml4_frame.phys_addr();
            unsafe { raw_set_perms_4k_in_pml4(pa, vaddr, perms, true)? };
            pa
        };
        let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        Ok(())
    }

    pub fn set_perms_4k_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.set_perms_4k(vaddr, perms);
        }
        unsafe { raw_set_perms_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr, perms, false) }
    }

    pub fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: VirtAddr, perms: PagePerms) -> Result<bool, HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.set_perms_4k_user_jit_no_shootdown(vaddr, perms);
        }
        unsafe { raw_set_perms_4k_user_jit_no_flush_in_pml4(g.pml4_frame.phys_addr(), vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, old_pa) = {
            let g = self.inner.lock();
            #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
            if let Some(ref sim) = g.sim {
                return sim.unmap_4k(vaddr);
            }
            let pa = g.pml4_frame.phys_addr();
            let old = unsafe { raw_unmap_4k_in_pml4(pa, vaddr, true)? };
            (pa, old)
        };
        let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        Ok(old_pa)
    }

    pub fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        if vaddr >= USER_CANONICAL_END {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.unmap_4k(vaddr);
        }
        unsafe { raw_unmap_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr, false) }
    }

    pub fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        if page_count > 0 {
            let cr3 = self.cr3_phys();
            if cr3 != 0 {
                let _ = crate::smp_tlb::shootdown_tlb_for_cr3(cr3, start_vaddr, page_count);
            }
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            unsafe { raw_translate_in_pml4(self.cr3_phys_cached, vaddr) }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            let g = self.inner.lock();
            if let Some(ref sim) = g.sim {
                return sim.translate(vaddr);
            }
            unsafe { raw_translate_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
        }
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            unsafe { raw_copy_from_pml4(self.cr3_phys_cached, vaddr, dst) }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            let g = self.inner.lock();
            unsafe { raw_copy_from_pml4(g.pml4_frame.phys_addr(), vaddr, dst) }
        }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            unsafe { raw_copy_to_pml4(self.cr3_phys_cached, vaddr, src) }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            let g = self.inner.lock();
            unsafe { raw_copy_to_pml4(g.pml4_frame.phys_addr(), vaddr, src) }
        }
    }
}

impl Drop for UserPmap {
    fn drop(&mut self) {
        let mut g = self.inner.lock();
        dealloc_frames_batch(&mut g.pt_frames);
        let pml4 = core::mem::replace(&mut g.pml4_frame, PhysFrame { phys_addr: 0 });
        dealloc_frame(pml4);
    }
}

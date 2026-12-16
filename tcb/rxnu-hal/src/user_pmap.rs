//! Per-process isolated 4-level `CR3` page table (`UserPmap`) and batched TLB shootdown helpers.

use super::{
    dealloc_frame, raw_copy_from_pml4, raw_copy_to_pml4, raw_map_4k_in_pml4,
    raw_map_4k_in_pml4_opts, raw_set_perms_4k_in_pml4,
    raw_set_perms_4k_user_jit_no_flush_in_pml4, raw_translate_in_pml4, raw_unmap_4k_in_pml4,
    PagePerms, PhysAddr, PhysFrame, VirtAddr, PAGE_SIZE,
};
use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::vec::Vec;

struct UserPmapInner {
    pml4_frame: PhysFrame,
    pt_frames: Vec<PhysFrame>,
}

/// Independent per-process 4-level `CR3` page table (`UserPmap`):
/// - Zeroes user lower half `PML4[0..256]` (enforcing unmapped `0..4GiB` `__PAGEZERO` & independent user VAs).
/// - Shares kernel high half `PML4[256..512]` (`PHYS_DIRECT_MAP_BASE`, `.rkext`, MMIO, kernel `.text`/`.data`).
/// - Automatically maps global 64-bit `Commpage` (`0x0000_7FFF_FFE0_0000`) if installed.
/// - Reclaims 100% of allocated user page-table frames (`PML4` + `PDPT`/`PD`/`PT`) on `Drop`!
pub struct UserPmap {
    inner: IrqSpinLock<UserPmapInner>,
}

impl UserPmap {
    pub fn new() -> Result<Self, HalError> {
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            return Err(HalError::NotInitialized);
        }

        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            use super::{alloc_frame, GLOBAL_COMMPAGE_PHYS, KERNEL_PMAP};
            use core::sync::atomic::Ordering;
            use rxnu_boot_proto::{COMM_PAGE64_BASE_ADDR, PHYS_DIRECT_MAP_BASE};

            let kernel_pml4_pa = KERNEL_PMAP.pml4_phys();
            if kernel_pml4_pa == 0 {
                return Err(HalError::NotInitialized);
            }
            let pml4_frame = alloc_frame()?;
            let user_pml4_pa = pml4_frame.phys_addr();
            unsafe {
                let src_hi = (PHYS_DIRECT_MAP_BASE + kernel_pml4_pa + 256 * 8) as *const u64;
                let dst_hi = (PHYS_DIRECT_MAP_BASE + user_pml4_pa + 256 * 8) as *mut u64;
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
                inner: IrqSpinLock::new(UserPmapInner {
                    pml4_frame,
                    pt_frames,
                }),
            })
        }
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.inner.lock().pml4_frame.phys_addr()
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, replaced) = {
            let mut g = self.inner.lock();
            let pa = g.pml4_frame.phys_addr();
            let rep =
                unsafe { raw_map_4k_in_pml4(pa, vaddr, phys_addr, perms, Some(&mut g.pt_frames))? };
            (pa, rep)
        };
        if replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        }
        Ok(())
    }

    pub fn map_4k_user_jit(
        &self,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        perms: PagePerms,
    ) -> Result<(), HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, replaced) = {
            let mut g = self.inner.lock();
            let pa = g.pml4_frame.phys_addr();
            let rep = unsafe {
                raw_map_4k_in_pml4_opts(pa, vaddr, paddr, perms, true, Some(&mut g.pt_frames))?
            };
            (pa, rep)
        };
        if replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        }
        Ok(())
    }

    /// Batch-maps contiguous 4 KiB pages starting at `start_vaddr` under a single `UserPmap`
    /// spinlock acquisition, emitting zero `invlpg`s on fresh PTEs and at most 1 batched cross-core
    /// TLB shootdown if any previously present PTE was replaced.
    pub fn map_4k_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<(), HalError> {
        if phys_addrs.is_empty() {
            return Ok(());
        }
        let span = (phys_addrs.len() as u64)
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(HalError::OutOfBounds)?;
        let end_va = start_vaddr.checked_add(span).ok_or(HalError::OutOfBounds)?;
        if end_va > 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, any_replaced) = {
            let mut g = self.inner.lock();
            let pa = g.pml4_frame.phys_addr();
            let mut any_rep = false;
            for (i, &phys) in phys_addrs.iter().enumerate() {
                let va = start_vaddr + (i * PAGE_SIZE) as u64;
                if unsafe { raw_map_4k_in_pml4(pa, va, phys, perms, Some(&mut g.pt_frames))? } {
                    any_rep = true;
                }
            }
            (pa, any_rep)
        };
        if any_replaced {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, start_vaddr, phys_addrs.len());
        }
        Ok(())
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let pml4_pa = {
            let g = self.inner.lock();
            let pa = g.pml4_frame.phys_addr();
            unsafe { raw_set_perms_4k_in_pml4(pa, vaddr, perms, true)? };
            pa
        };
        let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        Ok(())
    }

    pub fn set_perms_4k_no_shootdown(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        let pa = g.pml4_frame.phys_addr();
        unsafe { raw_set_perms_4k_in_pml4(pa, vaddr, perms, false) }
    }

    pub fn set_perms_4k_user_jit_no_shootdown(
        &self,
        vaddr: VirtAddr,
        perms: PagePerms,
    ) -> Result<bool, HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        let pa = g.pml4_frame.phys_addr();
        unsafe { raw_set_perms_4k_user_jit_no_flush_in_pml4(pa, vaddr, perms) }
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let (pml4_pa, old_pa) = {
            let g = self.inner.lock();
            let pa = g.pml4_frame.phys_addr();
            let old = unsafe { raw_unmap_4k_in_pml4(pa, vaddr, true)? };
            (pa, old)
        };
        let _ = crate::smp_tlb::shootdown_tlb_for_cr3(pml4_pa, vaddr, 1);
        Ok(old_pa)
    }

    pub fn unmap_4k_no_shootdown(&self, vaddr: u64) -> Result<u64, HalError> {
        if vaddr >= 0x0000_8000_0000_0000 {
            return Err(HalError::OutOfBounds);
        }
        let g = self.inner.lock();
        let pa = g.pml4_frame.phys_addr();
        unsafe { raw_unmap_4k_in_pml4(pa, vaddr, false) }
    }

    pub fn shootdown_tlb_range(&self, start_vaddr: u64, page_count: usize) {
        if page_count > 0 {
            let _ = crate::smp_tlb::shootdown_tlb_for_cr3(
                self.cr3_phys(),
                start_vaddr,
                page_count,
            );
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        let g = self.inner.lock();
        unsafe { raw_translate_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
    }

    pub fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let g = self.inner.lock();
        unsafe { raw_copy_from_pml4(g.pml4_frame.phys_addr(), vaddr, dst) }
    }

    pub fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        let g = self.inner.lock();
        unsafe { raw_copy_to_pml4(g.pml4_frame.phys_addr(), vaddr, src) }
    }
}

impl Drop for UserPmap {
    fn drop(&mut self) {
        let mut g = self.inner.lock();
        g.pt_frames.clear(); // PhysFrame::drop reclaims every user page table frame automatically!
        let dummy = PhysFrame { phys_addr: 0 };
        let pml4 = core::mem::replace(&mut g.pml4_frame, dummy);
        dealloc_frame(pml4);
    }
}

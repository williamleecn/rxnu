//! Host-simulated 64-bit `x86_64` leaf PTE map (`SimPmap`) mirroring hardware
//! `PTE_BORROWED_RO` (`Bit 9`) and `W^X` invariants identically on host unit tests.

use super::super::{
    PagePerms, PhysAddr, VirtAddr, PAGE_SIZE, PTE_ACCESSED_DIRTY_MASK, PTE_ADDR_MASK,
    PTE_BORROWED_RO, PTE_PRESENT,
};
use super::{validate_user_slice, USER_CANONICAL_END};
use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

#[inline]
fn validate_user_4k_va(vaddr: u64) -> Result<(), HalError> {
    if vaddr >= USER_CANONICAL_END {
        return Err(HalError::OutOfBounds);
    }
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    Ok(())
}

/// Safe `no_std` simulated 64-bit x86_64 leaf PTE map mirroring hardware `PTE_BORROWED_RO` (`Bit 9`)
/// and `W^X` invariants identically on host (`not(target_os = "none")`) unit tests.
pub struct SimPmap {
    ptes: IrqSpinLock<BTreeMap<u64, u64>>,
}

impl Default for SimPmap {
    fn default() -> Self {
        Self::new()
    }
}

impl SimPmap {
    pub fn new() -> Self {
        Self { ptes: IrqSpinLock::new(BTreeMap::new()) }
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        if (phys_addr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let bits = perms.to_pte_bits()?;
        self.ptes.lock().insert(vaddr, (phys_addr & PTE_ADDR_MASK) | bits);
        Ok(())
    }

    pub fn map_4k_user_jit(&self, vaddr: VirtAddr, paddr: PhysAddr, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        if (paddr & 0xFFF) != 0 || !perms.user {
            return Err(HalError::InvalidArgument);
        }
        let bits = perms.to_pte_bits_allow_user_jit(true)?;
        self.ptes.lock().insert(vaddr, (paddr & PTE_ADDR_MASK) | bits);
        Ok(())
    }

    pub fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        if phys_addrs.is_empty() {
            return Ok(());
        }
        validate_user_slice(start_vaddr, phys_addrs)?;
        let bits = perms.to_pte_bits()?;
        let mut g = self.ptes.lock();
        for (i, &pa) in phys_addrs.iter().enumerate() {
            g.insert(start_vaddr + (i * PAGE_SIZE) as u64, (pa & PTE_ADDR_MASK) | bits);
        }
        Ok(())
    }

    pub fn map_4k_borrowed_ro_slice(
        &self,
        start_vaddr: u64,
        phys_addrs: &[u64],
        perms: PagePerms,
    ) -> Result<usize, HalError> {
        if phys_addrs.is_empty() {
            return Ok(0);
        }
        validate_user_slice(start_vaddr, phys_addrs)?;
        let leaf_bits = perms.to_borrowed_ro_pte_bits()?;
        let mut g = self.ptes.lock();
        let mut newly_borrowed = 0usize;
        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = start_vaddr + (i * PAGE_SIZE) as u64;
            let was_borrowed = g
                .get(&va)
                .map(|&old| (old & (PTE_PRESENT | PTE_BORROWED_RO)) == (PTE_PRESENT | PTE_BORROWED_RO))
                .unwrap_or(false);
            if !was_borrowed {
                newly_borrowed += 1;
            }
            g.insert(va, (pa & PTE_ADDR_MASK) | leaf_bits);
        }
        Ok(newly_borrowed)
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        let _ = perms.to_pte_bits()?;
        let mut g = self.ptes.lock();
        let old = g.get(&vaddr).copied().ok_or(HalError::NotMapped)?;
        let new_pte = PagePerms::apply_set_perms_to_pte(old, perms, false)?;
        g.insert(vaddr, new_pte);
        Ok(())
    }

    pub fn set_perms_4k_user_jit_no_shootdown(&self, vaddr: VirtAddr, perms: PagePerms) -> Result<bool, HalError> {
        validate_user_4k_va(vaddr)?;
        if !perms.user {
            return Err(HalError::InvalidArgument);
        }
        let _ = perms.to_pte_bits_allow_user_jit(true)?;
        let mut g = self.ptes.lock();
        let Some(&old) = g.get(&vaddr) else {
            return Ok(false);
        };
        let new_pte = PagePerms::apply_set_perms_to_pte(old, perms, true)?;
        if new_pte == old {
            return Ok(false);
        }
        g.insert(vaddr, new_pte);
        Ok(true)
    }

    pub fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        validate_user_4k_va(vaddr)?;
        let old = self.ptes.lock().remove(&vaddr).ok_or(HalError::NotMapped)?;
        Ok(old & PTE_ADDR_MASK)
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        let pte = *self.ptes.lock().get(&(vaddr & !0xFFFu64))?;
        if (pte & PTE_PRESENT) == 0 {
            None
        } else {
            Some((pte & PTE_ADDR_MASK) | (vaddr & 0xFFF))
        }
    }

    pub fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        let pte = *self.ptes.lock().get(&(vaddr & !0xFFFu64))?;
        if (pte & (PTE_PRESENT | PTE_BORROWED_RO)) == (PTE_PRESENT | PTE_BORROWED_RO) {
            Some(pte & PTE_ADDR_MASK)
        } else {
            None
        }
    }

    pub fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        if (start_vaddr & 0xFFF) != 0 || max_pages == 0 || start_vaddr >= USER_CANONICAL_END {
            return 0;
        }
        let target = max_pages.min(((USER_CANONICAL_END - start_vaddr) >> 12) as usize);
        let end_va = start_vaddr + (target as u64) * (PAGE_SIZE as u64);
        let g = self.ptes.lock();
        for (&va, &pte) in g.range(start_vaddr..end_va) {
            if (pte & PTE_PRESENT) != 0 {
                return ((va - start_vaddr) >> 12) as usize;
            }
        }
        target
    }

    pub fn unmap_range_4k_no_shootdown(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        if (start_vaddr & 0xFFF) != 0 || page_count == 0 {
            return (0, None);
        }
        let end_va = start_vaddr
            .saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64))
            .min(USER_CANONICAL_END);
        if start_vaddr >= end_va {
            return (0, None);
        }
        let mut g = self.ptes.lock();
        let keys: Vec<u64> = g.range(start_vaddr..end_va).map(|(&k, _)| k).collect();
        let mut borrowed_cleared = 0usize;
        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
        for va in keys {
            if let Some(old) = g.remove(&va) {
                if (old & PTE_BORROWED_RO) != 0 {
                    borrowed_cleared += 1;
                }
                min_va = Some(min_va.map_or(va, |m| m.min(va)));
                max_va = max_va.max(va);
            }
        }
        (borrowed_cleared, min_va.map(|lo| (lo, max_va)))
    }

    pub fn update_borrowed_ro_range_no_shootdown(
        &self,
        start_vaddr: u64,
        page_count: usize,
        unmap: bool,
        ro_perms: PagePerms,
    ) -> Result<(usize, Option<(u64, u64)>), HalError> {
        if (start_vaddr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let leaf_bits = if unmap { 0 } else { ro_perms.to_borrowed_ro_pte_bits()? };
        if page_count == 0 {
            return Ok((0, None));
        }
        let end_va = start_vaddr
            .saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64))
            .min(USER_CANONICAL_END);
        if start_vaddr >= end_va {
            return Ok((0, None));
        }
        let mut g = self.ptes.lock();
        let keys: Vec<u64> = g
            .range(start_vaddr..end_va)
            .filter_map(|(&k, &pte)| {
                if (pte & (PTE_PRESENT | PTE_BORROWED_RO)) == (PTE_PRESENT | PTE_BORROWED_RO) {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        let mut borrowed_unmapped = 0usize;
        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
        for va in keys {
            if unmap {
                g.remove(&va);
                borrowed_unmapped += 1;
                min_va = Some(min_va.map_or(va, |m| m.min(va)));
                max_va = max_va.max(va);
            } else if let Some(pte) = g.get_mut(&va) {
                let new_pte = (*pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits;
                if new_pte != *pte {
                    *pte = new_pte;
                    min_va = Some(min_va.map_or(va, |m| m.min(va)));
                    max_va = max_va.max(va);
                }
            }
        }
        Ok((borrowed_unmapped, min_va.map(|lo| (lo, max_va))))
    }
}

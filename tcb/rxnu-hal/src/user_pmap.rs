//! Per-process isolated 4-level `CR3` page table (`UserPmap`), `PTE_BORROWED_RO` (`Bit 9`)
//! immutable page-cache PTE operations, 2 MiB PT-leaf batch slice mapping, hierarchical unmapped
//! scan & range unmap, and host-simulation `SimPmap`.

use super::{
    alloc_frame, dealloc_frame, dealloc_frames_batch, flush_tlb_page, phys_to_virt_ptr, pml4_idxs,
    raw_copy_from_pml4, raw_copy_to_pml4, raw_map_4k_in_pml4, raw_map_4k_in_pml4_opts,
    raw_translate_in_pml4, raw_unmap_4k_in_pml4, walk_4k_leaf_ptr, PagePerms, PhysAddr, PhysFrame,
    VirtAddr, GLOBAL_COMMPAGE_PHYS, KERNEL_PMAP, PAGE_SIZE, PTE_ACCESSED_DIRTY_MASK, PTE_ADDR_MASK,
    PTE_BORROWED_RO, PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};
use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_boot_proto::COMM_PAGE64_BASE_ADDR;

const USER_CANONICAL_END: u64 = 0x0000_8000_0000_0000;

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

/// Resolves or allocates `PML4 -> PDPT -> PD -> PT` once for `vaddr`'s 2 MiB `PT` leaf table (`512` entries).
pub(super) unsafe fn resolve_or_alloc_pt_table(
    pml4_pa: u64,
    vaddr: u64,
    user_access: bool,
    owned_tables: &mut Option<&mut Vec<PhysFrame>>,
) -> Result<u64, HalError> {
    let idxs = pml4_idxs(vaddr);
    let inter_flags = (PTE_PRESENT | PTE_WRITABLE) | if user_access { PTE_USER } else { 0 };
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry_ptr = phys_to_virt_ptr(table_pa + (idx as u64) * 8) as *mut u64;
        let entry = *entry_ptr;
        if (entry & PTE_PRESENT) != 0 {
            if (entry & PTE_HUGE) != 0 {
                return Err(HalError::AlreadyMappedHugePage);
            }
            if user_access && (entry & PTE_USER) == 0 {
                *entry_ptr = entry | PTE_USER;
            }
            table_pa = entry & PTE_ADDR_MASK;
        } else {
            let new_pt = alloc_frame()?;
            let new_pa = new_pt.phys_addr();
            if let Some(list) = owned_tables.as_deref_mut() {
                list.push(new_pt);
            } else {
                let _ = new_pt.into_raw_phys();
            }
            *entry_ptr = new_pa | inter_flags;
            table_pa = new_pa;
        }
    }
    Ok(table_pa)
}

pub(super) unsafe fn raw_set_perms_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    perms: PagePerms,
    flush_local: bool,
) -> Result<(), HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let _ = perms.to_pte_bits()?;
    let pte_ptr = walk_4k_leaf_ptr(pml4_pa, vaddr, HalError::NotMapped)?;
    *pte_ptr = PagePerms::apply_set_perms_to_pte(*pte_ptr, perms, false)?;
    if flush_local {
        flush_tlb_page(vaddr);
    }
    Ok(())
}

pub(super) unsafe fn raw_set_perms_4k_user_jit_no_flush_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    perms: PagePerms,
) -> Result<bool, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let _ = perms.to_pte_bits_allow_user_jit(true)?;
    if !perms.user {
        return Err(HalError::InvalidArgument);
    }
    let pte_ptr = match walk_4k_leaf_ptr(pml4_pa, vaddr, HalError::AlreadyMappedHugePage) {
        Ok(ptr) => ptr,
        Err(HalError::NotMapped) => return Ok(false),
        Err(e) => return Err(e),
    };
    let old = *pte_ptr;
    if (old & PTE_PRESENT) == 0 {
        return Ok(false);
    }
    let new_pte = PagePerms::apply_set_perms_to_pte(old, perms, true)?;
    if new_pte == old {
        return Ok(false);
    }
    *pte_ptr = new_pte;
    Ok(true)
}

unsafe fn raw_map_4k_batch_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    phys_addrs: &[u64],
    leaf_bits: u64,
    user_access: bool,
    borrowed_ro: bool,
    mut owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<(usize, bool), HalError> {
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let last_off = ((phys_addrs.len() - 1) as u64)
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(HalError::OutOfBounds)?;
    let last_va = start_vaddr.checked_add(last_off).ok_or(HalError::OutOfBounds)?;
    if borrowed_ro && last_va.checked_add(PAGE_SIZE as u64).is_none() {
        return Err(HalError::OutOfBounds);
    }
    for &pa in phys_addrs {
        if (pa & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
    }
    let mut newly_borrowed = 0usize;
    let mut any_replaced = false;
    let mut idx = 0usize;
    while idx < phys_addrs.len() {
        let chunk_va = start_vaddr + (idx as u64) * (PAGE_SIZE as u64);
        let pt_slot = ((chunk_va >> 12) & 0x1FF) as usize;
        let chunk_len = (phys_addrs.len() - idx).min(512 - pt_slot);
        let pt_pa = resolve_or_alloc_pt_table(pml4_pa, chunk_va, user_access, &mut owned_tables)?;
        let pt_base = phys_to_virt_ptr(pt_pa) as *mut u64;
        for k in 0..chunk_len {
            let va = chunk_va + (k as u64) * (PAGE_SIZE as u64);
            let pte_ptr = pt_base.add(pt_slot + k);
            let old_pte = *pte_ptr;
            let was_present = (old_pte & PTE_PRESENT) != 0;
            if borrowed_ro && (old_pte & (PTE_PRESENT | PTE_BORROWED_RO)) != (PTE_PRESENT | PTE_BORROWED_RO) {
                newly_borrowed += 1;
            }
            let new_pte = (phys_addrs[idx + k] & PTE_ADDR_MASK) | leaf_bits;
            *pte_ptr = new_pte;
            if was_present && (!borrowed_ro || old_pte != new_pte) {
                flush_tlb_page(va);
                any_replaced = true;
            }
        }
        idx += chunk_len;
    }
    Ok((newly_borrowed, any_replaced))
}

/// Maps a contiguous 4-KiB virtual slice in `pml4_pa`, resolving `PML4 -> PDPT -> PD -> PT` once per 2 MiB boundary.
pub(super) unsafe fn raw_map_4k_slice_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    phys_addrs: &[u64],
    perms: PagePerms,
    owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<bool, HalError> {
    if phys_addrs.is_empty() {
        return Ok(false);
    }
    if (start_vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = perms.to_pte_bits()?;
    let (_, rep) = raw_map_4k_batch_in_pml4(pml4_pa, start_vaddr, phys_addrs, leaf_bits, perms.user, false, owned_tables)?;
    Ok(rep)
}

/// Maps a contiguous 4-KiB borrowed-RO slice (`PTE_BORROWED_RO`), resolving `PT` leaves once per 2 MiB boundary.
pub(super) unsafe fn raw_map_4k_borrowed_ro_slice_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    phys_addrs: &[u64],
    perms: PagePerms,
    owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<(usize, bool), HalError> {
    if phys_addrs.is_empty() {
        return Ok((0, false));
    }
    if (start_vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = perms.to_borrowed_ro_pte_bits()?;
    raw_map_4k_batch_in_pml4(pml4_pa, start_vaddr, phys_addrs, leaf_bits, true, true, owned_tables)
}

pub(super) unsafe fn raw_translate_borrowed_ro_4k_in_pml4(pml4_pa: u64, vaddr: u64) -> Option<u64> {
    let pte_ptr = walk_4k_leaf_ptr(pml4_pa, vaddr, HalError::NotMapped).ok()?;
    let pte = *pte_ptr;
    if (pte & (PTE_PRESENT | PTE_BORROWED_RO)) == (PTE_PRESENT | PTE_BORROWED_RO) {
        Some(pte & PTE_ADDR_MASK)
    } else {
        None
    }
}

/// Counts contiguous unmapped 4-KiB pages starting at `start_vaddr` (up to `max_pages`), skipping
/// absent `PML4` (`512 GiB`), `PDPT` (`1 GiB`), and `PD` (`2 MiB`) subtrees in a single hierarchical jump.
pub(super) unsafe fn raw_unmapped_prefix_len_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    max_pages: usize,
) -> usize {
    if pml4_pa == 0 || (start_vaddr & 0xFFF) != 0 || max_pages == 0 || start_vaddr >= USER_CANONICAL_END {
        return 0;
    }
    let target_pages = max_pages.min(((USER_CANONICAL_END - start_vaddr) >> 12) as usize);
    let end_va = start_vaddr + (target_pages as u64) * (PAGE_SIZE as u64);
    let mut cur_va = start_vaddr;
    while cur_va < end_va {
        let e0 = *(phys_to_virt_ptr(pml4_pa + ((cur_va >> 39) & 0x1FF) * 8) as *const u64);
        if (e0 & PTE_PRESENT) == 0 {
            cur_va = (((cur_va >> 39) + 1) << 39).min(end_va);
            continue;
        }
        if (e0 & PTE_HUGE) != 0 {
            return ((cur_va - start_vaddr) >> 12) as usize;
        }
        let e1 = *(phys_to_virt_ptr((e0 & PTE_ADDR_MASK) + ((cur_va >> 30) & 0x1FF) * 8) as *const u64);
        if (e1 & PTE_PRESENT) == 0 {
            cur_va = (((cur_va >> 30) + 1) << 30).min(end_va);
            continue;
        }
        if (e1 & PTE_HUGE) != 0 {
            return ((cur_va - start_vaddr) >> 12) as usize;
        }
        let e2 = *(phys_to_virt_ptr((e1 & PTE_ADDR_MASK) + ((cur_va >> 21) & 0x1FF) * 8) as *const u64);
        if (e2 & PTE_PRESENT) == 0 {
            cur_va = (((cur_va >> 21) + 1) << 21).min(end_va);
            continue;
        }
        if (e2 & PTE_HUGE) != 0 {
            return ((cur_va - start_vaddr) >> 12) as usize;
        }
        let pt_end = (((cur_va >> 21) + 1) << 21).min(end_va);
        let pt_base = phys_to_virt_ptr(e2 & PTE_ADDR_MASK) as *const u64;
        while cur_va < pt_end {
            if (*pt_base.add(((cur_va >> 12) & 0x1FF) as usize) & PTE_PRESENT) != 0 {
                return ((cur_va - start_vaddr) >> 12) as usize;
            }
            cur_va += PAGE_SIZE as u64;
        }
    }
    target_pages
}

unsafe fn walk_present_4k_ptes_in_range(
    pml4_pa: u64,
    start_vaddr: u64,
    page_count: usize,
    mut visit: impl FnMut(u64, *mut u64, u64),
) {
    if pml4_pa == 0 || (start_vaddr & 0xFFF) != 0 || page_count == 0 {
        return;
    }
    let end_va = start_vaddr
        .saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64))
        .min(USER_CANONICAL_END);
    let mut cur_va = start_vaddr;
    while cur_va < end_va {
        let i0 = ((cur_va >> 39) & 0x1FF) as u64;
        let e0 = *(phys_to_virt_ptr(pml4_pa + i0 * 8) as *const u64);
        if (e0 & PTE_PRESENT) == 0 {
            cur_va = (((cur_va >> 39) + 1) << 39).min(end_va);
            continue;
        }
        let pdpt_pa = e0 & PTE_ADDR_MASK;
        let i1 = ((cur_va >> 30) & 0x1FF) as u64;
        let e1 = *(phys_to_virt_ptr(pdpt_pa + i1 * 8) as *const u64);
        if (e1 & PTE_PRESENT) == 0 || (e1 & PTE_HUGE) != 0 {
            cur_va = (((cur_va >> 30) + 1) << 30).min(end_va);
            continue;
        }
        let pd_pa = e1 & PTE_ADDR_MASK;
        let i2 = ((cur_va >> 21) & 0x1FF) as u64;
        let e2 = *(phys_to_virt_ptr(pd_pa + i2 * 8) as *const u64);
        if (e2 & PTE_PRESENT) == 0 || (e2 & PTE_HUGE) != 0 {
            cur_va = (((cur_va >> 21) + 1) << 21).min(end_va);
            continue;
        }
        let pt_pa = e2 & PTE_ADDR_MASK;
        let pt_end = (((cur_va >> 21) + 1) << 21).min(end_va);
        while cur_va < pt_end {
            let i3 = ((cur_va >> 12) & 0x1FF) as u64;
            let pte_ptr = phys_to_virt_ptr(pt_pa + i3 * 8) as *mut u64;
            let old = *pte_ptr;
            if (old & PTE_PRESENT) != 0 {
                visit(cur_va, pte_ptr, old);
            }
            cur_va += PAGE_SIZE as u64;
        }
    }
}

pub(super) unsafe fn raw_unmap_range_4k_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    page_count: usize,
    clear_commpage_global: bool,
) -> (usize, Option<(u64, u64)>) {
    let mut borrowed_cleared = 0usize;
    let mut min_va: Option<u64> = None;
    let mut max_va: u64 = 0;
    walk_present_4k_ptes_in_range(pml4_pa, start_vaddr, page_count, |cur_va, pte_ptr, old| {
        *pte_ptr = 0;
        if (old & PTE_BORROWED_RO) != 0 {
            borrowed_cleared += 1;
        }
        if clear_commpage_global && cur_va == COMM_PAGE64_BASE_ADDR {
            GLOBAL_COMMPAGE_PHYS.store(0, Ordering::Release);
        }
        min_va = Some(min_va.map_or(cur_va, |m| m.min(cur_va)));
        max_va = max_va.max(cur_va);
    });
    (borrowed_cleared, min_va.map(|lo| (lo, max_va)))
}

pub(super) unsafe fn raw_update_borrowed_ro_range_in_pml4(
    pml4_pa: u64,
    start_vaddr: u64,
    page_count: usize,
    unmap: bool,
    ro_perms: PagePerms,
) -> Result<(usize, Option<(u64, u64)>), HalError> {
    if (start_vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = if unmap { 0 } else { ro_perms.to_borrowed_ro_pte_bits()? };
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let mut borrowed_unmapped = 0usize;
    let mut min_va: Option<u64> = None;
    let mut max_va: u64 = 0;
    walk_present_4k_ptes_in_range(pml4_pa, start_vaddr, page_count, |cur_va, pte_ptr, old| {
        if (old & PTE_BORROWED_RO) == 0 {
            return;
        }
        if unmap {
            *pte_ptr = 0;
            borrowed_unmapped += 1;
            min_va = Some(min_va.map_or(cur_va, |m| m.min(cur_va)));
            max_va = max_va.max(cur_va);
        } else {
            let new_pte = (old & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits;
            if new_pte != old {
                *pte_ptr = new_pte;
                min_va = Some(min_va.map_or(cur_va, |m| m.min(cur_va)));
                max_va = max_va.max(cur_va);
            }
        }
    });
    Ok((borrowed_unmapped, min_va.map(|lo| (lo, max_va))))
}

struct UserPmapInner {
    pml4_frame: PhysFrame,
    pt_frames: Vec<PhysFrame>,
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    sim: Option<SimPmap>,
}

/// Independent per-process 4-level `CR3` page table (`UserPmap`).
pub struct UserPmap {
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
            inner: IrqSpinLock::new(UserPmapInner {
                pml4_frame: PhysFrame { phys_addr: 0 },
                pt_frames: Vec::new(),
                sim: Some(SimPmap::new()),
            }),
        }
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.inner.lock().pml4_frame.phys_addr()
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
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.translate_borrowed_ro_4k(vaddr);
        }
        unsafe { raw_translate_borrowed_ro_4k_in_pml4(g.pml4_frame.phys_addr(), vaddr) }
    }

    pub fn unmapped_prefix_len(&self, start_vaddr: u64, max_pages: usize) -> usize {
        if start_vaddr >= USER_CANONICAL_END {
            return 0;
        }
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.unmapped_prefix_len(start_vaddr, max_pages);
        }
        unsafe { raw_unmapped_prefix_len_in_pml4(g.pml4_frame.phys_addr(), start_vaddr, max_pages) }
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
        let g = self.inner.lock();
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        if let Some(ref sim) = g.sim {
            return sim.translate(vaddr);
        }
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
        dealloc_frames_batch(&mut g.pt_frames);
        let pml4 = core::mem::replace(&mut g.pml4_frame, PhysFrame { phys_addr: 0 });
        dealloc_frame(pml4);
    }
}

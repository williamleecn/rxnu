//! Raw 4-level `PML4` 2-MiB leaf batch mapping, `PTE_BORROWED_RO` slice/range walkers,
//! hierarchical unmapped-prefix scan, and range unmapping primitives.

use super::super::{
    alloc_frame, flush_tlb_page, phys_to_virt_ptr, pml4_idxs, walk_4k_leaf_ptr, PagePerms,
    PhysFrame, GLOBAL_COMMPAGE_PHYS, PAGE_SIZE, PTE_ACCESSED_DIRTY_MASK, PTE_ADDR_MASK,
    PTE_BORROWED_RO, PTE_HUGE, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};
use super::USER_CANONICAL_END;
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_boot_proto::COMM_PAGE64_BASE_ADDR;

/// Resolves or allocates `PML4 -> PDPT -> PD -> PT` once for `vaddr`'s 2 MiB `PT` leaf table (`512` entries).
pub(in crate::mm) unsafe fn resolve_or_alloc_pt_table(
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

pub(in crate::mm) unsafe fn raw_set_perms_4k_in_pml4(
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

pub(in crate::mm) unsafe fn raw_set_perms_4k_user_jit_no_flush_in_pml4(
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
            let new_pte = (phys_addrs[idx + k] & PTE_ADDR_MASK) | leaf_bits;
            if (old_pte & !PTE_ACCESSED_DIRTY_MASK) == new_pte {
                continue;
            }
            let was_present = (old_pte & PTE_PRESENT) != 0;
            if borrowed_ro && (old_pte & (PTE_PRESENT | PTE_BORROWED_RO)) != (PTE_PRESENT | PTE_BORROWED_RO) {
                newly_borrowed += 1;
            }
            *pte_ptr = new_pte;
            if was_present {
                flush_tlb_page(va);
                any_replaced = true;
            }
        }
        idx += chunk_len;
    }
    Ok((newly_borrowed, any_replaced))
}

/// Maps a contiguous 4-KiB virtual slice in `pml4_pa`, resolving `PML4 -> PDPT -> PD -> PT` once per 2 MiB boundary.
pub(in crate::mm) unsafe fn raw_map_4k_slice_in_pml4(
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
pub(in crate::mm) unsafe fn raw_map_4k_borrowed_ro_slice_in_pml4(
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

pub(in crate::mm) unsafe fn raw_translate_borrowed_ro_4k_in_pml4(pml4_pa: u64, vaddr: u64) -> Option<u64> {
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
pub(in crate::mm) unsafe fn raw_unmapped_prefix_len_in_pml4(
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

pub(in crate::mm) unsafe fn raw_unmap_range_4k_in_pml4(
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

pub(in crate::mm) unsafe fn raw_update_borrowed_ro_range_in_pml4(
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

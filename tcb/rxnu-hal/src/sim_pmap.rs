//! Host-simulated 64-bit `x86_64` leaf PTE map (`SimPmap`) mirroring hardware
//! `PTE_BORROWED_RO` (`Bit 9`) and `W^X` invariants identically on host unit tests.
//!
//! Sharded across 16 64-byte cache-line-aligned `IrqRwLock<BTreeMap<u64, u64>>` shards
//! indexed by SplitMix64 of `vaddr >> 12`, paired with `mapped_pages: AtomicUsize` for
//! 0-lock empty fast-paths and concurrent multi-core shared `.read()` translations.

use super::super::{
    PagePerms, PhysAddr, VirtAddr, PAGE_SIZE, PTE_ACCESSED_DIRTY_MASK, PTE_ADDR_MASK,
    PTE_BORROWED_RO, PTE_PRESENT,
};
use super::{validate_user_slice, USER_CANONICAL_END};
use crate::sync::IrqRwLock;
use crate::HalError;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const SIM_PMAP_SHARDS: usize = 16;

#[repr(align(64))]
struct SimPmapShard {
    ptes: IrqRwLock<BTreeMap<u64, u64>>,
}

impl SimPmapShard {
    fn new() -> Self {
        Self {
            ptes: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

#[inline]
fn sim_pmap_shard_idx(vaddr: u64) -> usize {
    let mut x = vaddr >> 12;
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    (x as usize) & (SIM_PMAP_SHARDS - 1)
}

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
    shards: [SimPmapShard; SIM_PMAP_SHARDS],
    mapped_pages: AtomicUsize,
}

impl Default for SimPmap {
    fn default() -> Self {
        Self::new()
    }
}

impl SimPmap {
    pub fn new() -> Self {
        Self {
            shards: core::array::from_fn(|_| SimPmapShard::new()),
            mapped_pages: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub const fn sim_pmap_shard_align() -> usize {
        core::mem::align_of::<SimPmapShard>()
    }

    #[inline]
    pub fn mapped_pages(&self) -> usize {
        self.mapped_pages.load(Ordering::Acquire)
    }

    #[inline]
    fn shard(&self, vaddr: u64) -> &SimPmapShard {
        &self.shards[sim_pmap_shard_idx(vaddr)]
    }

    pub fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        if (phys_addr & 0xFFF) != 0 {
            return Err(HalError::InvalidArgument);
        }
        let bits = perms.to_pte_bits()?;
        let mut g = self.shard(vaddr).ptes.write();
        if g.insert(vaddr, (phys_addr & PTE_ADDR_MASK) | bits).is_none() {
            self.mapped_pages.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    pub fn map_4k_user_jit(&self, vaddr: VirtAddr, paddr: PhysAddr, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        if (paddr & 0xFFF) != 0 || !perms.user {
            return Err(HalError::InvalidArgument);
        }
        let bits = perms.to_pte_bits_allow_user_jit(true)?;
        let mut g = self.shard(vaddr).ptes.write();
        if g.insert(vaddr, (paddr & PTE_ADDR_MASK) | bits).is_none() {
            self.mapped_pages.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    pub fn map_4k_slice(&self, start_vaddr: u64, phys_addrs: &[u64], perms: PagePerms) -> Result<(), HalError> {
        if phys_addrs.is_empty() {
            return Ok(());
        }
        validate_user_slice(start_vaddr, phys_addrs)?;
        let bits = perms.to_pte_bits()?;
        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = start_vaddr + (i * PAGE_SIZE) as u64;
            let mut g = self.shard(va).ptes.write();
            if g.insert(va, (pa & PTE_ADDR_MASK) | bits).is_none() {
                self.mapped_pages.fetch_add(1, Ordering::AcqRel);
            }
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
        let mut newly_borrowed = 0usize;
        for (i, &pa) in phys_addrs.iter().enumerate() {
            let va = start_vaddr + (i * PAGE_SIZE) as u64;
            let mut g = self.shard(va).ptes.write();
            let old_opt = g.insert(va, (pa & PTE_ADDR_MASK) | leaf_bits);
            let was_borrowed = old_opt
                .map(|old| (old & (PTE_PRESENT | PTE_BORROWED_RO)) == (PTE_PRESENT | PTE_BORROWED_RO))
                .unwrap_or(false);
            if old_opt.is_none() {
                self.mapped_pages.fetch_add(1, Ordering::AcqRel);
            }
            if !was_borrowed {
                newly_borrowed += 1;
            }
        }
        Ok(newly_borrowed)
    }

    pub fn set_perms_4k(&self, vaddr: u64, perms: PagePerms) -> Result<(), HalError> {
        validate_user_4k_va(vaddr)?;
        let _ = perms.to_pte_bits()?;
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return Err(HalError::NotMapped);
        }
        let mut g = self.shard(vaddr).ptes.write();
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
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return Ok(false);
        }
        let mut g = self.shard(vaddr).ptes.write();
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
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return Err(HalError::NotMapped);
        }
        let old = self.shard(vaddr).ptes.write().remove(&vaddr).ok_or(HalError::NotMapped)?;
        self.mapped_pages.fetch_sub(1, Ordering::AcqRel);
        Ok(old & PTE_ADDR_MASK)
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return None;
        }
        let page_va = vaddr & !0xFFFu64;
        let pte = *self.shard(page_va).ptes.read().get(&page_va)?;
        if (pte & PTE_PRESENT) == 0 {
            None
        } else {
            Some((pte & PTE_ADDR_MASK) | (vaddr & 0xFFF))
        }
    }

    pub fn translate_borrowed_ro_4k(&self, vaddr: u64) -> Option<u64> {
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return None;
        }
        let page_va = vaddr & !0xFFFu64;
        let pte = *self.shard(page_va).ptes.read().get(&page_va)?;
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
        if self.mapped_pages.load(Ordering::Acquire) == 0 {
            return target;
        }
        if target <= 64 {
            for i in 0..target {
                let va = start_vaddr + (i as u64) * (PAGE_SIZE as u64);
                if let Some(&pte) = self.shard(va).ptes.read().get(&va) {
                    if (pte & PTE_PRESENT) != 0 {
                        return i;
                    }
                }
            }
            return target;
        }
        let end_va = start_vaddr + (target as u64) * (PAGE_SIZE as u64);
        let mut earliest: Option<u64> = None;
        for shard in &self.shards {
            let hi = earliest.unwrap_or(end_va);
            if start_vaddr >= hi {
                break;
            }
            let g = shard.ptes.read();
            for (&va, &pte) in g.range(start_vaddr..hi) {
                if (pte & PTE_PRESENT) != 0 {
                    earliest = Some(va);
                    break;
                }
            }
        }
        match earliest {
            Some(va) => ((va - start_vaddr) >> 12) as usize,
            None => target,
        }
    }

    pub fn unmap_range_4k_no_shootdown(&self, start_vaddr: u64, page_count: usize) -> (usize, Option<(u64, u64)>) {
        if (start_vaddr & 0xFFF) != 0 || page_count == 0 {
            return (0, None);
        }
        let end_va = start_vaddr
            .saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64))
            .min(USER_CANONICAL_END);
        if start_vaddr >= end_va || self.mapped_pages.load(Ordering::Acquire) == 0 {
            return (0, None);
        }
        let mut borrowed_cleared = 0usize;
        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
        for shard in &self.shards {
            let mut g = shard.ptes.write();
            let keys: Vec<u64> = g.range(start_vaddr..end_va).map(|(&k, _)| k).collect();
            let mut removed = 0usize;
            for va in keys {
                if let Some(old) = g.remove(&va) {
                    removed += 1;
                    if (old & PTE_BORROWED_RO) != 0 {
                        borrowed_cleared += 1;
                    }
                    min_va = Some(min_va.map_or(va, |m| m.min(va)));
                    max_va = max_va.max(va);
                }
            }
            if removed != 0 {
                self.mapped_pages.fetch_sub(removed, Ordering::AcqRel);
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
        if start_vaddr >= end_va || self.mapped_pages.load(Ordering::Acquire) == 0 {
            return Ok((0, None));
        }
        let mut borrowed_unmapped = 0usize;
        let mut min_va: Option<u64> = None;
        let mut max_va: u64 = 0;
        for shard in &self.shards {
            let mut g = shard.ptes.write();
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
            let mut removed = 0usize;
            for va in keys {
                if unmap {
                    if g.remove(&va).is_some() {
                        removed += 1;
                        borrowed_unmapped += 1;
                        min_va = Some(min_va.map_or(va, |m| m.min(va)));
                        max_va = max_va.max(va);
                    }
                } else if let Some(pte) = g.get_mut(&va) {
                    let new_pte = (*pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits;
                    if new_pte != *pte {
                        *pte = new_pte;
                        min_va = Some(min_va.map_or(va, |m| m.min(va)));
                        max_va = max_va.max(va);
                    }
                }
            }
            if removed != 0 {
                self.mapped_pages.fetch_sub(removed, Ordering::AcqRel);
            }
        }
        Ok((borrowed_unmapped, min_va.map(|lo| (lo, max_va))))
    }
}

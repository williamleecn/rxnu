//! Page protection flags (`PagePerms`), `W^X` / `PTE_BORROWED_RO` leaf PTE transitions,
//! raw 4-level `PML4` 4-KiB page walkers/mappers, and physical direct-map copy helpers.

use super::*;

/// Page mapping protection attributes (enforces `W^X` by default; explicit user `MAP_JIT` opts in via `*_user_jit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePerms {
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
    pub uncacheable: bool,
    pub write_combining: bool,
}

impl PagePerms {
    pub const KERNEL_RO: Self = Self { writable: false, executable: false, user: false, uncacheable: false, write_combining: false };
    pub const KERNEL_RW: Self = Self { writable: true, executable: false, user: false, uncacheable: false, write_combining: false };
    pub const KERNEL_RX: Self = Self { writable: false, executable: true, user: false, uncacheable: false, write_combining: false };
    pub const KERNEL_MMIO_UC: Self = Self { writable: true, executable: false, user: false, uncacheable: true, write_combining: false };
    /// Write-Combining (`IA32_PAT` PA4 = `0x01`, `PTE_PAT` = bit 7) for linear VRAM framebuffers.
    pub const KERNEL_FB_WC: Self = Self { writable: true, executable: false, user: false, uncacheable: false, write_combining: true };
    pub const USER_RO_COMMPAGE: Self = Self { writable: false, executable: false, user: true, uncacheable: false, write_combining: false };
    pub const USER_RX: Self = Self { writable: false, executable: true, user: true, uncacheable: false, write_combining: false };
    pub const USER_RO: Self = Self { writable: false, executable: false, user: true, uncacheable: false, write_combining: false };
    pub const USER_RW: Self = Self { writable: true, executable: false, user: true, uncacheable: false, write_combining: false };
    pub const USER_RWX: Self = Self { writable: true, executable: true, user: true, uncacheable: false, write_combining: false };

    #[inline]
    pub const fn to_pte_bits(self) -> Result<u64, HalError> {
        self.to_pte_bits_allow_user_jit(false)
    }

    pub const fn to_pte_bits_allow_user_jit(self, allow_user_jit: bool) -> Result<u64, HalError> {
        if self.writable && self.executable && !(allow_user_jit && self.user && !self.uncacheable && !self.write_combining) {
            return Err(HalError::WxViolation);
        }
        let mut bits = PTE_PRESENT;
        if self.writable {
            bits |= PTE_WRITABLE;
        }
        if self.user {
            bits |= PTE_USER;
        }
        if self.uncacheable {
            bits |= PTE_PWT | PTE_PCD;
        } else if self.write_combining {
            bits |= PTE_PAT;
        }
        if !self.user {
            bits |= PTE_GLOBAL;
        }
        if !self.executable {
            bits |= PTE_NO_EXECUTE;
        }
        Ok(bits)
    }

    /// Encodes a borrowed immutable user read-only leaf PTE (`PTE_BORROWED_RO = 0x200`).
    pub const fn to_borrowed_ro_pte_bits(self) -> Result<u64, HalError> {
        if self.writable || !self.user || self.uncacheable || self.write_combining {
            return Err(HalError::InvalidArgument);
        }
        match self.to_pte_bits() {
            Ok(bits) => Ok(bits | PTE_BORROWED_RO),
            Err(e) => Err(e),
        }
    }

    /// Applies `set_perms` to an existing leaf PTE word, rejecting writable upgrades on `PTE_BORROWED_RO`.
    pub const fn apply_set_perms_to_pte(
        old_pte: u64,
        perms: PagePerms,
        allow_user_jit: bool,
    ) -> Result<u64, HalError> {
        if (old_pte & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        let leaf_bits = if allow_user_jit {
            if !perms.user {
                return Err(HalError::InvalidArgument);
            }
            match perms.to_pte_bits_allow_user_jit(true) {
                Ok(b) => b,
                Err(e) => return Err(e),
            }
        } else {
            match perms.to_pte_bits() {
                Ok(b) => b,
                Err(e) => return Err(e),
            }
        };
        if (old_pte & PTE_BORROWED_RO) != 0 {
            if perms.writable {
                return Err(HalError::WxViolation);
            }
            return Ok(
                (old_pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK | PTE_BORROWED_RO)) | leaf_bits,
            );
        }
        Ok((old_pte & (PTE_ADDR_MASK | PTE_ACCESSED_DIRTY_MASK)) | leaf_bits)
    }
}

pub(super) unsafe fn walk_4k_leaf_ptr(
    pml4_pa: u64,
    vaddr: u64,
    huge_err: HalError,
) -> Result<*mut u64, HalError> {
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for &idx in &idxs[..3] {
        let entry = *(phys_to_virt_ptr(table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 {
            return Err(HalError::NotMapped);
        }
        if (entry & PTE_HUGE) != 0 {
            return Err(huge_err);
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    Ok(phys_to_virt_ptr(table_pa + (idxs[3] as u64) * 8) as *mut u64)
}

pub(super) unsafe fn raw_map_4k_in_pml4_opts(
    pml4_pa: u64,
    vaddr: u64,
    phys_addr: u64,
    perms: PagePerms,
    allow_user_jit: bool,
    mut owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<bool, HalError> {
    if (vaddr & 0xFFF) != 0 || (phys_addr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let leaf_bits = if allow_user_jit {
        let bits = perms.to_pte_bits_allow_user_jit(true)?;
        if !perms.user {
            return Err(HalError::InvalidArgument);
        }
        bits
    } else {
        perms.to_pte_bits()?
    };
    if pml4_pa == 0 {
        return Err(HalError::NotInitialized);
    }
    let pt_pa = user_pmap::resolve_or_alloc_pt_table(pml4_pa, vaddr, perms.user, &mut owned_tables)?;
    let pte_ptr = phys_to_virt_ptr(pt_pa + (((vaddr >> 12) & 0x1FF) * 8)) as *mut u64;
    let old_pte = *pte_ptr;
    let new_pte = (phys_addr & PTE_ADDR_MASK) | leaf_bits;
    if (old_pte & !PTE_ACCESSED_DIRTY_MASK) == new_pte {
        return Ok(false);
    }
    let was_present = (old_pte & PTE_PRESENT) != 0;
    *pte_ptr = new_pte;
    if was_present {
        flush_tlb_page(vaddr);
    }
    Ok(was_present)
}

#[inline]
pub(super) unsafe fn raw_map_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    phys_addr: u64,
    perms: PagePerms,
    owned_tables: Option<&mut Vec<PhysFrame>>,
) -> Result<bool, HalError> {
    raw_map_4k_in_pml4_opts(pml4_pa, vaddr, phys_addr, perms, false, owned_tables)
}

pub(super) unsafe fn raw_unmap_4k_in_pml4(
    pml4_pa: u64,
    vaddr: u64,
    flush_local: bool,
) -> Result<u64, HalError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(HalError::InvalidArgument);
    }
    let pte_ptr = walk_4k_leaf_ptr(pml4_pa, vaddr, HalError::NotMapped)?;
    let old = *pte_ptr;
    if (old & PTE_PRESENT) == 0 {
        return Err(HalError::NotMapped);
    }
    *pte_ptr = 0;
    if flush_local {
        flush_tlb_page(vaddr);
    }
    Ok(old & PTE_ADDR_MASK)
}

pub(crate) unsafe fn raw_translate_in_pml4(pml4_pa: u64, vaddr: u64) -> Option<u64> {
    if pml4_pa == 0 {
        return None;
    }
    let idxs = pml4_idxs(vaddr);
    let mut table_pa = pml4_pa;
    for (level, &idx) in idxs.iter().enumerate() {
        let entry = *(phys_to_virt_ptr(table_pa + (idx as u64) * 8) as *const u64);
        if (entry & PTE_PRESENT) == 0 {
            return None;
        }
        if level == 2 && (entry & PTE_HUGE) != 0 {
            return Some((entry & 0x000F_FFFF_FFE0_0000) | (vaddr & 0x1F_FFFF));
        }
        if level == 3 {
            return Some((entry & PTE_ADDR_MASK) | (vaddr & 0xFFF));
        }
        table_pa = entry & PTE_ADDR_MASK;
    }
    None
}

pub(super) unsafe fn raw_copy_from_pml4(
    pml4_pa: u64,
    vaddr: u64,
    dst: &mut [u8],
) -> Result<(), HalError> {
    let mut copied = 0usize;
    let limit = direct_map_limit();
    while copied < dst.len() {
        let cur_va = vaddr.checked_add(copied as u64).ok_or(HalError::OutOfBounds)?;
        let phys = raw_translate_in_pml4(pml4_pa, cur_va).ok_or(HalError::NotMapped)?;
        if phys >= limit {
            return Err(HalError::OutOfBounds);
        }
        let chunk = (dst.len() - copied).min(PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1)));
        core::ptr::copy_nonoverlapping(
            phys_to_virt_ptr(phys) as *const u8,
            dst.as_mut_ptr().add(copied),
            chunk,
        );
        copied += chunk;
    }
    Ok(())
}

pub(super) unsafe fn raw_copy_to_pml4(pml4_pa: u64, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
    let mut written = 0usize;
    let limit = direct_map_limit();
    while written < src.len() {
        let cur_va = vaddr.checked_add(written as u64).ok_or(HalError::OutOfBounds)?;
        let phys = raw_translate_in_pml4(pml4_pa, cur_va).ok_or(HalError::NotMapped)?;
        if phys >= limit {
            return Err(HalError::OutOfBounds);
        }
        let chunk = (src.len() - written).min(PAGE_SIZE - ((cur_va as usize) & (PAGE_SIZE - 1)));
        core::ptr::copy_nonoverlapping(src.as_ptr().add(written), phys_to_virt_ptr(phys), chunk);
        written += chunk;
    }
    Ok(())
}

pub fn copy_from_phys(phys_addr: u64, dst: &mut [u8]) -> Result<(), HalError> {
    if dst.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(dst.len() as u64).ok_or(HalError::OutOfBounds)?;
    let lim = direct_map_limit();
    if end > lim || lim == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            phys_to_virt_ptr(phys_addr) as *const u8,
            dst.as_mut_ptr(),
            dst.len(),
        );
    }
    Ok(())
}

pub fn copy_to_phys(phys_addr: u64, src: &[u8]) -> Result<(), HalError> {
    if src.is_empty() {
        return Ok(());
    }
    let end = phys_addr.checked_add(src.len() as u64).ok_or(HalError::OutOfBounds)?;
    let lim = direct_map_limit();
    if end > lim || lim == 0 {
        return Err(HalError::OutOfBounds);
    }
    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), phys_to_virt_ptr(phys_addr), src.len()) };
    Ok(())
}

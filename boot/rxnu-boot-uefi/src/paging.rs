//! Pre-allocated 4-level `x86_64` page table builder used during UEFI -> High-Half handoff.

use crate::elf::{LoadedSegment, PF_W, PF_X};
use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_HUGE_2M: u64 = 1 << 7;
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_NO_EXECUTE: u64 = 1 << 63;
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Bump pool of pre-zeroed 4KiB physical frames reserved from UEFI BootServices
/// before `ExitBootServices` so page table construction never allocates dynamically.
pub struct BootPtPool {
    base_phys: u64,
    total_frames: usize,
    used_frames: usize,
}

impl BootPtPool {
    pub unsafe fn new(base_phys: u64, total_frames: usize) -> Self {
        core::ptr::write_bytes(base_phys as *mut u8, 0, total_frames * 4096);
        Self {
            base_phys,
            total_frames,
            used_frames: 0,
        }
    }

    pub fn alloc_table(&mut self) -> Result<u64, &'static str> {
        if self.used_frames >= self.total_frames {
            return Err("BootPtPool exhausted");
        }
        let phys = self.base_phys + (self.used_frames as u64) * 4096;
        self.used_frames += 1;
        Ok(phys)
    }
}

unsafe fn get_or_create_next_table(
    parent_phys: u64,
    index: usize,
    pool: &mut BootPtPool,
) -> Result<u64, &'static str> {
    let entry_ptr = (parent_phys as *mut u64).add(index);
    let entry = *entry_ptr;
    if (entry & PTE_PRESENT) != 0 {
        Ok(entry & ADDR_MASK)
    } else {
        let next_phys = pool.alloc_table()?;
        *entry_ptr = next_phys | PTE_PRESENT | PTE_WRITABLE;
        Ok(next_phys)
    }
}

pub unsafe fn map_2mib_huge(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    flags: u64,
    pool: &mut BootPtPool,
) -> Result<(), &'static str> {
    let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
    let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;

    let pdpt = get_or_create_next_table(pml4_phys, p4_idx, pool)?;
    let pd = get_or_create_next_table(pdpt, p3_idx, pool)?;
    let pd_entry = (pd as *mut u64).add(p2_idx);
    *pd_entry = (paddr & 0x000F_FFFF_FFE0_0000) | flags | PTE_PRESENT | PTE_HUGE_2M;
    Ok(())
}

pub unsafe fn map_4kib_page(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    flags: u64,
    pool: &mut BootPtPool,
) -> Result<(), &'static str> {
    let p4_idx = ((vaddr >> 39) & 0x1FF) as usize;
    let p3_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let p2_idx = ((vaddr >> 21) & 0x1FF) as usize;
    let p1_idx = ((vaddr >> 12) & 0x1FF) as usize;

    let pdpt = get_or_create_next_table(pml4_phys, p4_idx, pool)?;
    let pd = get_or_create_next_table(pdpt, p3_idx, pool)?;
    let pt = get_or_create_next_table(pd, p2_idx, pool)?;
    let pt_entry = (pt as *mut u64).add(p1_idx);
    *pt_entry = (paddr & ADDR_MASK) | flags | PTE_PRESENT;
    Ok(())
}

/// Builds the complete initial RXNU 4-level PML4:
/// 1. Identity map `0..identity_limit` (covering `>= 4 GiB` OVMF `LoadImage` placement on 4+ GiB VMs)
///    so execution continues smoothly across `mov cr3` -> high-half `jmp`.
/// 2. High-half linear direct map `PHYS_DIRECT_MAP_BASE + phys` (`0..aligned_limit`, `RW- NX`).
/// 3. High-half kernel ELF segments at `0xFFFF_FF80_0020_0000+` enforcing strict `W^X` (`PF_W` / `PF_X`).
pub unsafe fn build_initial_pml4(
    pool: &mut BootPtPool,
    direct_map_limit: u64,
    segments: &[LoadedSegment],
) -> Result<u64, &'static str> {
    let pml4_phys = pool.alloc_table()?;

    let four_gib = 4u64 * 1024 * 1024 * 1024;
    let aligned_limit = ((direct_map_limit.max(four_gib)) + 0x1F_FFFF) & !0x1F_FFFFu64;
    let identity_limit = aligned_limit.min(32u64 * 1024 * 1024 * 1024);

    // 1. Identity map `0..identity_limit` for smooth UEFI -> Kernel trampoline transition
    //    even when OVMF places `BOOTX64.EFI` above the 4 GiB Q35 MMIO hole (`0x1_0000_0000+`).
    let mut addr = 0u64;
    while addr < identity_limit {
        map_2mib_huge(pml4_phys, addr, addr, PTE_WRITABLE, pool)?;
        addr += 2 * 1024 * 1024;
    }

    // 2. High-half linear physical direct map (`RW- NX Global`).
    let mut phys = 0u64;
    while phys < aligned_limit {
        map_2mib_huge(
            pml4_phys,
            PHYS_DIRECT_MAP_BASE + phys,
            phys,
            PTE_WRITABLE | PTE_GLOBAL | PTE_NO_EXECUTE,
            pool,
        )?;
        phys += 2 * 1024 * 1024;
    }

    // 3. Map each loaded ELF64 kernel segment with exact 4KiB page permissions (`W^X`).
    for seg in segments {
        let mut pte_flags = PTE_GLOBAL;
        if (seg.flags & PF_W) != 0 {
            pte_flags |= PTE_WRITABLE;
        }
        if (seg.flags & PF_X) == 0 {
            pte_flags |= PTE_NO_EXECUTE;
        }
        for page_idx in 0..seg.num_pages {
            let off = (page_idx as u64) * 4096;
            map_4kib_page(
                pml4_phys,
                seg.vaddr_start + off,
                seg.phys_start + off,
                pte_flags,
                pool,
            )?;
        }
    }

    Ok(pml4_phys)
}

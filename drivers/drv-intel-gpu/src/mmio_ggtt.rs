//! Intel PCI Stolen Memory discovery (`MGGC` / `BGSM` / 64-bit `BDSM`), Forcewake domains,
//! PAT initialization, and 64-bit GGTT Page Table management.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};

use bus_pcie::PciDevice;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::mmio::IntelMmioBus;

// ============================================================================
// Stolen Memory & GGTT Aperture Discovery (`MGGC`, `BGSM`, 64-bit `BDSM`)
// ============================================================================

/// Decoded Intel PCI stolen memory and GGTT sizing parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StolenMemoryInfo {
    pub mggc_raw: u16,
    pub gms: u8,
    pub ggms: u8,
    pub stolen_base: u64,
    pub stolen_size_bytes: u64,
    pub ggtt_size_bytes: u64,
    pub used_bdsm_64bit: bool,
}

/// Decodes `MGGC` GMS byte into stolen memory size in bytes.
pub const fn decode_mggc_stolen_bytes(gms: u8) -> u64 {
    match gms {
        0 | 0xFF => 0,
        MGGC_GMS_4MB_START..=MGGC_GMS_4MB_END => {
            ((gms - (MGGC_GMS_4MB_START - 1)) as u64) * MGGC_GMS_4MB_STEP
        }
        _ => (gms as u64) * MGGC_GMS_32MB_STEP,
    }
}

/// Decodes `MGGC` GGMS 2-bit field into GGTT table size in bytes.
pub const fn decode_mggc_ggtt_bytes(ggms: u8) -> u64 {
    match ggms & 0x3 {
        1 => GGTT_SIZE_2MB,
        2 => GGTT_SIZE_4MB,
        3 => GGTT_SIZE_8MB,
        _ => 0,
    }
}

/// Reads `MGGC (0x50)` and `BGSM (0xB4)` or ADL-P 64-bit `BDSM (0xC0/0xC4)` from PCI config space.
pub fn discover_stolen_memory(
    pci: &PciDevice,
    gen: IntelGpuGen,
) -> Result<StolenMemoryInfo, KernReturn> {
    let mggc_raw = pci
        .read_cfg_u16(PCI_CFG_MGGC)
        .map_err(|_| KernReturn::Failure)?;
    let gms = ((mggc_raw >> MGGC_GMS_SHIFT) & MGGC_GMS_MASK) as u8;
    let ggms = ((mggc_raw >> MGGC_GGMS_SHIFT) & MGGC_GGMS_MASK) as u8;
    let stolen_size_bytes = decode_mggc_stolen_bytes(gms);
    let ggtt_size_bytes = decode_mggc_ggtt_bytes(ggms);

    let (stolen_base, used_bdsm_64bit) = if gen.is_adlp() {
        let lo = pci
            .read_cfg_u32(PCI_CFG_BDSM_LO)
            .map_err(|_| KernReturn::Failure)? as u64;
        let hi = pci
            .read_cfg_u32(PCI_CFG_BDSM_HI)
            .map_err(|_| KernReturn::Failure)? as u64;
        let bdsm = ((hi << 32) | lo) & BDSM_ADDR_MASK;
        if bdsm != 0 {
            (bdsm, true)
        } else {
            let bgsm = (pci
                .read_cfg_u32(PCI_CFG_BGSM)
                .map_err(|_| KernReturn::Failure)?
                & BGSM_ADDR_MASK) as u64;
            (bgsm, false)
        }
    } else {
        let bgsm = (pci
            .read_cfg_u32(PCI_CFG_BGSM)
            .map_err(|_| KernReturn::Failure)?
            & BGSM_ADDR_MASK) as u64;
        (bgsm, false)
    };

    Ok(StolenMemoryInfo {
        mggc_raw,
        gms,
        ggms,
        stolen_base,
        stolen_size_bytes,
        ggtt_size_bytes,
        used_bdsm_64bit,
    })
}

// ============================================================================
// Forcewake Domains & PAT Initialization
// ============================================================================

/// Intel GT power-well Forcewake domains across Gen9.5 and Gen12/ADL-P.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcewakeDomain {
    Render,
    Media,
    Blitter,
    GlobalBlitter,
    Vcs0,
    Vcs2,
    Vecs0,
}

impl ForcewakeDomain {
    /// Returns `(req_offset, ack_offset)` for this domain on the specified Intel generation.
    pub const fn registers(self, gen: IntelGpuGen) -> Result<(usize, usize), KernReturn> {
        match (self, gen.is_gen12()) {
            (Self::Render, _) => Ok((FORCEWAKE_RENDER_REQ, FORCEWAKE_RENDER_ACK)),
            (Self::Media, false) => Ok((FORCEWAKE_MEDIA_GEN9_REQ, FORCEWAKE_MEDIA_GEN9_ACK)),
            (Self::Blitter, false) => Ok((FORCEWAKE_BLITTER_REQ, FORCEWAKE_BLITTER_ACK)),
            (Self::GlobalBlitter | Self::Blitter, true) => {
                Ok((FORCEWAKE_BLITTER_REQ, FORCEWAKE_BLITTER_ACK))
            }
            (Self::Vcs0, true) => Ok((FORCEWAKE_VCS0_GEN12_REQ, FORCEWAKE_VCS0_GEN12_ACK)),
            (Self::Vcs2, true) => Ok((FORCEWAKE_VCS2_GEN12_REQ, FORCEWAKE_VCS2_GEN12_ACK)),
            (Self::Vecs0, true) => Ok((FORCEWAKE_VECS0_GEN12_REQ, FORCEWAKE_VECS0_GEN12_ACK)),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Encodes a masked 32-bit Intel Forcewake write: `((1 << bit) << 16) | (wake << bit)`.
#[inline]
pub const fn encode_forcewake_masked(bit: u32, wake: bool) -> u32 {
    ((1u32 << bit) << 16) | ((wake as u32) << bit)
}

fn forcewake_set(
    mmio: &dyn IntelMmioBus,
    gen: IntelGpuGen,
    domain: ForcewakeDomain,
    wake: bool,
) -> Result<(), KernReturn> {
    let (req_off, ack_off) = domain.registers(gen)?;
    let bit_mask = 1u32 << FORCEWAKE_KERNEL_BIT;
    mmio.write32(req_off, encode_forcewake_masked(FORCEWAKE_KERNEL_BIT, wake))?;
    for _ in 0..FORCEWAKE_POLL_LIMIT {
        let ack = mmio.read32(ack_off)?;
        if ((ack & bit_mask) != 0) == wake {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(KernReturn::OperationTimedOut)
}

/// Acquires the given Forcewake domain and waits for hardware ACK.
pub fn forcewake_acquire(
    mmio: &dyn IntelMmioBus,
    gen: IntelGpuGen,
    domain: ForcewakeDomain,
) -> Result<(), KernReturn> {
    forcewake_set(mmio, gen, domain, true)
}

/// Releases the given Forcewake domain and waits for hardware ACK drop.
pub fn forcewake_release(
    mmio: &dyn IntelMmioBus,
    gen: IntelGpuGen,
    domain: ForcewakeDomain,
) -> Result<(), KernReturn> {
    forcewake_set(mmio, gen, domain, false)
}

/// Executes `f` while holding Forcewake on `domain`, always releasing afterward.
pub fn with_forcewake<T, F>(
    mmio: &dyn IntelMmioBus,
    gen: IntelGpuGen,
    domain: ForcewakeDomain,
    f: F,
) -> Result<T, KernReturn>
where
    F: FnOnce(&dyn IntelMmioBus) -> Result<T, KernReturn>,
{
    forcewake_acquire(mmio, gen, domain)?;
    let res = f(mmio);
    let rel = forcewake_release(mmio, gen, domain);
    match (res, rel) {
        (Ok(val), Ok(())) => Ok(val),
        (Err(e), _) => Err(e),
        (Ok(_), Err(e)) => Err(e),
    }
}

/// Programs Page Attribute Table (PAT) cacheability registers for Gen9.5 vs Gen12/ADL-P.
pub fn init_pat_registers(mmio: &dyn IntelMmioBus, gen: IntelGpuGen) -> Result<(), KernReturn> {
    if gen.is_gen12() {
        for (i, &val) in GEN12_PAT_VALUES.iter().enumerate() {
            mmio.write32(GEN12_PAT_BASE_REG + i * 4, val)?;
        }
    } else {
        mmio.write32(GEN9_PAT_LOW_REG, GEN9_PAT_LOW_VAL)?;
        mmio.write32(GEN9_PAT_HIGH_REG, GEN9_PAT_HIGH_VAL)?;
    }
    Ok(())
}

// ============================================================================
// 64-bit GGTT Page Table Manager
// ============================================================================

/// Encodes a 64-bit GGTT Page Table Entry.
/// On Gen12/ADL-P integrated GPUs, bit 1 (`LM` = Local/Discrete VRAM) is guaranteed `0`.
pub fn encode_ggtt_pte(
    gen: IntelGpuGen,
    phys_addr: u64,
    pat_index: u8,
) -> Result<u64, KernReturn> {
    let aligned_pa = phys_addr & GGTT_PTE_ADDR_MASK;
    if gen.is_gen12() {
        let pte = aligned_pa | GGTT_PTE_VALID;
        if (pte & GGTT_PTE_GEN12_LM) != 0 {
            return Err(KernReturn::InvalidValue);
        }
        Ok(pte)
    } else {
        let pat_bits = ((pat_index as u64) & GGTT_PTE_PAT_MASK) << GGTT_PTE_PAT_SHIFT;
        Ok(aligned_pa | pat_bits | GGTT_PTE_VALID)
    }
}

/// Descriptor for an active GGTT virtual address mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgttMapping {
    pub ggtt_addr: u64,
    pub num_pages: usize,
    pub pte_bar0_offset: usize,
}

struct GgttState {
    next_page: u64,
    max_pages: u64,
    allocations: BTreeMap<u64, usize>,
}

/// Global Graphics Translation Table (GGTT) linear allocator and 64-bit PTE programmer.
pub struct GgttManager {
    gen: IntelGpuGen,
    mmio: Arc<dyn IntelMmioBus>,
    active_mappings: AtomicUsize,
    state: IrqRwLock<GgttState>,
}

impl GgttManager {
    pub fn new(gen: IntelGpuGen, mmio: Arc<dyn IntelMmioBus>, ggtt_size_bytes: u64) -> Arc<Self> {
        let effective = if ggtt_size_bytes >= GGTT_SIZE_2MB {
            ggtt_size_bytes.min(BAR0_GGTT_LEN as u64)
        } else {
            BAR0_GGTT_LEN as u64
        };
        let max_pages = effective / (GGTT_PTE_BYTES as u64);
        Arc::new(Self {
            gen,
            mmio,
            active_mappings: AtomicUsize::new(0),
            state: IrqRwLock::new(GgttState {
                next_page: GGTT_ALLOC_BASE / GGTT_PAGE_SIZE,
                max_pages,
                allocations: BTreeMap::new(),
            }),
        })
    }

    #[inline]
    pub const fn gen(&self) -> IntelGpuGen {
        self.gen
    }

    /// Reserves `num_pages` contiguous GGTT virtual pages without writing PTEs yet.
    pub fn alloc_va_range(&self, num_pages: usize) -> Result<u64, KernReturn> {
        if num_pages == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let mut st = self.state.write();
        let end = st
            .next_page
            .checked_add(num_pages as u64)
            .ok_or(KernReturn::NoSpace)?;
        if end > st.max_pages {
            return Err(KernReturn::NoSpace);
        }
        let start_page = st.next_page;
        st.next_page = end;
        st.allocations.insert(start_page, num_pages);
        self.active_mappings
            .store(st.allocations.len(), Ordering::Release);
        Ok(start_page * GGTT_PAGE_SIZE)
    }

    /// Maps a list of 4 KiB physical frame addresses into contiguous GGTT space, writing
    /// 64-bit PTEs at `BAR0 + 0x80_0000 + page_index * 8` with posting readback and TLB flush.
    pub fn map_pages(&self, phys_frames: &[u64], pat_index: u8) -> Result<GgttMapping, KernReturn> {
        if phys_frames.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let ggtt_addr = self.alloc_va_range(phys_frames.len())?;
        let start_page = (ggtt_addr / GGTT_PAGE_SIZE) as usize;
        let pte_bar0_offset = BAR0_GGTT_OFFSET + start_page * GGTT_PTE_BYTES;

        let mut last_off = pte_bar0_offset;
        for (i, &phys) in phys_frames.iter().enumerate() {
            let pte = encode_ggtt_pte(self.gen, phys, pat_index)?;
            let off = pte_bar0_offset + i * GGTT_PTE_BYTES;
            self.mmio.write64(off, pte)?;
            last_off = off;
        }
        // Posting readback of the last PTE + GGTT flush write.
        let _ = self.mmio.read64(last_off)?;
        let _ = self.mmio.write32(GFX_FLSH_CNTL_GEN6, 1);

        Ok(GgttMapping {
            ggtt_addr,
            num_pages: phys_frames.len(),
            pte_bar0_offset,
        })
    }

    /// Maps a physically contiguous `[phys_base .. phys_base + size_bytes)` span into GGTT.
    pub fn map_contiguous_phys(
        &self,
        phys_base: u64,
        size_bytes: u64,
        pat_index: u8,
    ) -> Result<GgttMapping, KernReturn> {
        let num_pages = ((size_bytes.max(GGTT_PAGE_SIZE) + GGTT_PAGE_SIZE - 1) / GGTT_PAGE_SIZE)
            as usize;
        let mut frames = Vec::with_capacity(num_pages);
        let base = phys_base & !0xFFFu64;
        for i in 0..num_pages {
            frames.push(base + (i as u64) * GGTT_PAGE_SIZE);
        }
        self.map_pages(&frames, pat_index)
    }

    /// Clears PTEs for a previously allocated GGTT mapping and issues a posting readback.
    pub fn unmap(&self, ggtt_addr: u64) -> Result<(), KernReturn> {
        let start_page = ggtt_addr / GGTT_PAGE_SIZE;
        let num_pages = {
            let mut st = self.state.write();
            let pages = st
                .allocations
                .remove(&start_page)
                .ok_or(KernReturn::IoNotFound)?;
            self.active_mappings
                .store(st.allocations.len(), Ordering::Release);
            pages
        };
        let base_off = BAR0_GGTT_OFFSET + (start_page as usize) * GGTT_PTE_BYTES;
        let mut last_off = base_off;
        for i in 0..num_pages {
            let off = base_off + i * GGTT_PTE_BYTES;
            self.mmio.write64(off, 0)?;
            last_off = off;
        }
        let _ = self.mmio.read64(last_off)?;
        let _ = self.mmio.write32(GFX_FLSH_CNTL_GEN6, 1);
        Ok(())
    }

    /// Reads back the 64-bit GGTT PTE corresponding to `ggtt_addr`.
    pub fn read_pte(&self, ggtt_addr: u64) -> Result<u64, KernReturn> {
        let page = (ggtt_addr / GGTT_PAGE_SIZE) as usize;
        let off = BAR0_GGTT_OFFSET + page * GGTT_PTE_BYTES;
        self.mmio.read64(off)
    }

    /// Returns the number of currently tracked GGTT allocations (0 locks).
    #[inline]
    pub fn active_mapping_count(&self) -> usize {
        self.active_mappings.load(Ordering::Acquire)
    }
}

//! Intel GPU BAR0 (`GTTMMADR`) MMIO abstraction (`HardwareMmioBus` & `SimulatedMmioBus`),
//! PCI Stolen Memory discovery (`MGGC` / `BGSM` / 64-bit `BDSM`), Forcewake handshaking,
//! PAT initialization, and 64-bit GGTT Page Table management.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;

use crate::consts::*;

// ============================================================================
// IntelMmioBus Trait & Hardware / Simulated Implementations
// ============================================================================

/// Hardware-agnostic 32/64-bit BAR0 (`GTTMMADR`) MMIO + GGTT access trait.
pub trait IntelMmioBus: Send + Sync + 'static {
    fn read32(&self, off: usize) -> Result<u32, KernReturn>;
    fn write32(&self, off: usize, val: u32) -> Result<(), KernReturn>;
    fn read64(&self, off: usize) -> Result<u64, KernReturn>;
    fn write64(&self, off: usize, val: u64) -> Result<(), KernReturn>;
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Real PCIe BAR0 (`GTTMMADR`) MMIO + GGTT bus backed by hotplug-safe `Revocable<IoMem>` sub-ranges.
pub struct HardwareMmioBus {
    mmio: Revocable<IoMem>,
    ggtt: Option<Revocable<IoMem>>,
    total_len: usize,
}

impl HardwareMmioBus {
    /// Maps BAR0 (`GTTMMADR`) split into `[0..8 MiB)` MMIO and `[8 MiB..16 MiB)` GGTT sub-ranges.
    pub fn from_bar0(pci: &PciDevice) -> Result<Self, KernReturn> {
        let bar0 = pci.bars[0].ok_or(KernReturn::IoNoDevice)?;
        if bar0.phys_addr == 0 || bar0.size_bytes == 0 {
            return Err(KernReturn::IoNoDevice);
        }
        if bar0.size_bytes < BAR0_MMIO_LEN as u64 {
            let mmio = pci.map_bar_mmio(0).map_err(|_| KernReturn::InvalidAddress)?;
            return Ok(Self {
                mmio,
                ggtt: None,
                total_len: bar0.size_bytes as usize,
            });
        }
        let mmio = pci
            .map_bar_range(0, 0, BAR0_MMIO_LEN)
            .map_err(|_| KernReturn::InvalidAddress)?;
        let ggtt = if bar0.size_bytes >= BAR0_TOTAL_LEN as u64 {
            Some(
                pci.map_bar_range(0, BAR0_GGTT_OFFSET as u64, BAR0_GGTT_LEN)
                    .map_err(|_| KernReturn::InvalidAddress)?,
            )
        } else if bar0.size_bytes > BAR0_GGTT_OFFSET as u64 {
            let rem = (bar0.size_bytes - BAR0_GGTT_OFFSET as u64) as usize;
            Some(
                pci.map_bar_range(0, BAR0_GGTT_OFFSET as u64, rem)
                    .map_err(|_| KernReturn::InvalidAddress)?,
            )
        } else {
            None
        };
        let total_len = (bar0.size_bytes as usize).min(BAR0_TOTAL_LEN);
        Ok(Self {
            mmio,
            ggtt,
            total_len,
        })
    }

    /// Constructs a `HardwareMmioBus` from pre-mapped MMIO and optional GGTT `Revocable<IoMem>` windows.
    pub fn from_regions(
        mmio: Revocable<IoMem>,
        ggtt: Option<Revocable<IoMem>>,
        total_len: usize,
    ) -> Self {
        Self {
            mmio,
            ggtt,
            total_len,
        }
    }

    fn resolve(&self, off: usize) -> Result<(&Revocable<IoMem>, usize), KernReturn> {
        if off < BAR0_GGTT_OFFSET {
            Ok((&self.mmio, off))
        } else if let Some(ref g) = self.ggtt {
            Ok((g, off - BAR0_GGTT_OFFSET))
        } else {
            Err(KernReturn::InvalidAddress)
        }
    }
}

impl IntelMmioBus for HardwareMmioBus {
    fn read32(&self, off: usize) -> Result<u32, KernReturn> {
        let (win, rel) = self.resolve(off)?;
        let io = win.try_access().ok_or(KernReturn::IoNoDevice)?;
        io.read_u32(rel).map_err(|_| KernReturn::InvalidAddress)
    }

    fn write32(&self, off: usize, val: u32) -> Result<(), KernReturn> {
        let (win, rel) = self.resolve(off)?;
        let io = win.try_access().ok_or(KernReturn::IoNoDevice)?;
        io.write_u32(rel, val)
            .map_err(|_| KernReturn::InvalidAddress)
    }

    fn read64(&self, off: usize) -> Result<u64, KernReturn> {
        let (win, rel) = self.resolve(off)?;
        let io = win.try_access().ok_or(KernReturn::IoNoDevice)?;
        io.read_u64(rel).map_err(|_| KernReturn::InvalidAddress)
    }

    fn write64(&self, off: usize, val: u64) -> Result<(), KernReturn> {
        let (win, rel) = self.resolve(off)?;
        let io = win.try_access().ok_or(KernReturn::IoNoDevice)?;
        io.write_u64(rel, val)
            .map_err(|_| KernReturn::InvalidAddress)
    }

    fn len(&self) -> usize {
        self.total_len
    }
}

struct SimMmioState {
    regs: BTreeMap<usize, u32>,
    ggtt: BTreeMap<usize, u64>,
    write_log: Vec<(usize, u32)>,
    ggtt_write_log: Vec<(usize, u64)>,
    ggtt_read_log: Vec<usize>,
    total_len: usize,
}

/// Deterministic sparse simulated BAR0 MMIO + GGTT register bank for host verification.
/// Automatically reflects Forcewake masked requests into ACK registers, mirrors `PIPECONF`
/// enable (bit 31) into active status (bit 30), and models W1C semantics on `DE_PIPE_IIR`.
pub struct SimulatedMmioBus {
    state: IrqSpinLock<SimMmioState>,
}

impl SimulatedMmioBus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: IrqSpinLock::new(SimMmioState {
                regs: BTreeMap::new(),
                ggtt: BTreeMap::new(),
                write_log: Vec::new(),
                ggtt_write_log: Vec::new(),
                ggtt_read_log: Vec::new(),
                total_len: BAR0_TOTAL_LEN,
            }),
        })
    }

    /// Directly injects a 32-bit hardware register state (e.g., IRQ status) without logging a write.
    pub fn set_raw_reg(&self, off: usize, val: u32) {
        self.state.lock().regs.insert(off, val);
    }

    /// Reads a 32-bit register directly without erroring on default-zero entries.
    pub fn read_raw_reg(&self, off: usize) -> u32 {
        self.state.lock().regs.get(&off).copied().unwrap_or(0)
    }

    /// Reads a 64-bit GGTT PTE directly by BAR0 byte offset.
    pub fn read_raw_ggtt(&self, off: usize) -> u64 {
        self.state.lock().ggtt.get(&off).copied().unwrap_or(0)
    }

    /// Returns a snapshot of every 32-bit MMIO write `(offset, value)` in exact chronological order.
    pub fn write_log(&self) -> Vec<(usize, u32)> {
        self.state.lock().write_log.clone()
    }

    /// Returns a snapshot of every 64-bit GGTT PTE write `(bar0_offset, pte)`.
    pub fn ggtt_write_log(&self) -> Vec<(usize, u64)> {
        self.state.lock().ggtt_write_log.clone()
    }

    /// Returns a snapshot of every 64-bit GGTT posting readback offset.
    pub fn ggtt_read_log(&self) -> Vec<usize> {
        self.state.lock().ggtt_read_log.clone()
    }

    /// Clears recorded write/read trace logs while retaining register & GGTT contents.
    pub fn clear_logs(&self) {
        let mut st = self.state.lock();
        st.write_log.clear();
        st.ggtt_write_log.clear();
        st.ggtt_read_log.clear();
    }

    const fn forcewake_ack_for_req(req: usize) -> Option<usize> {
        match req {
            FORCEWAKE_RENDER_REQ => Some(FORCEWAKE_RENDER_ACK),
            FORCEWAKE_MEDIA_GEN9_REQ => Some(FORCEWAKE_MEDIA_GEN9_ACK),
            FORCEWAKE_BLITTER_REQ => Some(FORCEWAKE_BLITTER_ACK),
            FORCEWAKE_VCS0_GEN12_REQ => Some(FORCEWAKE_VCS0_GEN12_ACK),
            FORCEWAKE_VCS2_GEN12_REQ => Some(FORCEWAKE_VCS2_GEN12_ACK),
            FORCEWAKE_VECS0_GEN12_REQ => Some(FORCEWAKE_VECS0_GEN12_ACK),
            _ => None,
        }
    }

    const fn is_pipeconf_reg(off: usize) -> bool {
        const PIPECONF_B: usize = PIPECONF_BASE + PIPE_REG_STRIDE;
        const PIPECONF_C: usize = PIPECONF_BASE + 2 * PIPE_REG_STRIDE;
        const PIPECONF_D: usize = PIPECONF_BASE + 3 * PIPE_REG_STRIDE;
        const PIPECONF_EDP: usize = PIPECONF_BASE + TRANSCODER_EDP_OFFSET;
        matches!(
            off,
            PIPECONF_BASE | PIPECONF_B | PIPECONF_C | PIPECONF_D | PIPECONF_EDP
        )
    }

    const fn is_de_pipe_iir_reg(off: usize) -> bool {
        const IIR_A: usize = DE_PIPE_IIR_BASE;
        const IIR_B: usize = DE_PIPE_IIR_BASE + DE_PIPE_IRQ_STRIDE;
        const IIR_C: usize = DE_PIPE_IIR_BASE + 2 * DE_PIPE_IRQ_STRIDE;
        const IIR_D: usize = DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE;
        matches!(off, IIR_A | IIR_B | IIR_C | IIR_D)
    }
}

impl IntelMmioBus for SimulatedMmioBus {
    fn read32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off.checked_add(4).is_none_or(|e| e > BAR0_TOTAL_LEN) {
            return Err(KernReturn::InvalidAddress);
        }
        let st = self.state.lock();
        if off >= BAR0_GGTT_OFFSET {
            let aligned = off & !7usize;
            let val64 = st.ggtt.get(&aligned).copied().unwrap_or(0);
            return Ok(if (off & 4) == 0 {
                val64 as u32
            } else {
                (val64 >> 32) as u32
            });
        }
        Ok(st.regs.get(&off).copied().unwrap_or(0))
    }

    fn write32(&self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off.checked_add(4).is_none_or(|e| e > BAR0_TOTAL_LEN) {
            return Err(KernReturn::InvalidAddress);
        }
        let mut st = self.state.lock();
        if off >= BAR0_GGTT_OFFSET {
            let aligned = off & !7usize;
            let cur = st.ggtt.get(&aligned).copied().unwrap_or(0);
            let next = if (off & 4) == 0 {
                (cur & 0xFFFF_FFFF_0000_0000) | (val as u64)
            } else {
                (cur & 0x0000_0000_FFFF_FFFF) | ((val as u64) << 32)
            };
            st.ggtt.insert(aligned, next);
            st.ggtt_write_log.push((aligned, next));
            return Ok(());
        }

        st.write_log.push((off, val));

        if Self::is_de_pipe_iir_reg(off) {
            let cur = st.regs.get(&off).copied().unwrap_or(0);
            st.regs.insert(off, cur & !val);
            return Ok(());
        }

        if let Some(ack_off) = Self::forcewake_ack_for_req(off) {
            let mask = (val >> 16) & 0xFFFF;
            let bits = val & 0xFFFF;
            let cur_ack = st.regs.get(&ack_off).copied().unwrap_or(0);
            let next_ack = (cur_ack & !mask) | (bits & mask);
            st.regs.insert(off, val);
            st.regs.insert(ack_off, next_ack);
            return Ok(());
        }

        let stored = if Self::is_pipeconf_reg(off) {
            if (val & PIPECONF_ENABLE) != 0 {
                val | PIPECONF_STATE_ACTIVE
            } else {
                val & !PIPECONF_STATE_ACTIVE
            }
        } else {
            val
        };
        st.regs.insert(off, stored);
        Ok(())
    }

    fn read64(&self, off: usize) -> Result<u64, KernReturn> {
        if (off & 7) != 0 || off.checked_add(8).is_none_or(|e| e > BAR0_TOTAL_LEN) {
            return Err(KernReturn::InvalidAddress);
        }
        let mut st = self.state.lock();
        if off >= BAR0_GGTT_OFFSET {
            st.ggtt_read_log.push(off);
            return Ok(st.ggtt.get(&off).copied().unwrap_or(0));
        }
        let lo = st.regs.get(&off).copied().unwrap_or(0) as u64;
        let hi = st.regs.get(&(off + 4)).copied().unwrap_or(0) as u64;
        Ok((hi << 32) | lo)
    }

    fn write64(&self, off: usize, val: u64) -> Result<(), KernReturn> {
        if (off & 7) != 0 || off.checked_add(8).is_none_or(|e| e > BAR0_TOTAL_LEN) {
            return Err(KernReturn::InvalidAddress);
        }
        if off >= BAR0_GGTT_OFFSET {
            let mut st = self.state.lock();
            st.ggtt.insert(off, val);
            st.ggtt_write_log.push((off, val));
            return Ok(());
        }
        self.write32(off, val as u32)?;
        self.write32(off + 4, (val >> 32) as u32)
    }

    fn len(&self) -> usize {
        self.state.lock().total_len
    }
}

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
    state: IrqSpinLock<GgttState>,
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
            state: IrqSpinLock::new(GgttState {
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
        let mut st = self.state.lock();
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
        let num_pages = self
            .state
            .lock()
            .allocations
            .remove(&start_page)
            .ok_or(KernReturn::IoNotFound)?;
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

    /// Returns the number of currently tracked GGTT allocations.
    pub fn active_mapping_count(&self) -> usize {
        self.state.lock().allocations.len()
    }
}

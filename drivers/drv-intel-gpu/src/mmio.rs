//! Intel GPU BAR0 (`GTTMMADR`) MMIO abstraction (`HardwareMmioBus` & `SimulatedMmioBus`),
//! PCI Stolen Memory discovery (`MGGC` / `BGSM` / 64-bit `BDSM`), Forcewake handshaking,
//! PAT initialization, and 64-bit GGTT Page Table management.

#[path = "mmio_ggtt.rs"]
pub mod mmio_ggtt;
pub use mmio_ggtt::*;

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

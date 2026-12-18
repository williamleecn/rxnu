#![forbid(unsafe_code)]

//! PCI `BAR1`/`BAR2` Mapper, Simulated `16 KiB` `BAR1` Model (`SimulatedMptsasBar1`),
//! `MptsasAperture`, and `4096`-Byte Host `IoMem` Companion Synchronizers (`PassiveRamMptsasState`).

use alloc::boxed::Box;
use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use super::{kfail, MptsasEngineCore, ShadowDmaPages};
use crate::consts::*;

#[inline]
pub(crate) fn sanitize_sas_address(sas_address: u64) -> u64 {
    if sas_address == 0 || sas_address == u64::MAX {
        MPTSAS_SAS_ADDRESS_DEFAULT
    } else {
        sas_address
    }
}

/// Maps `BAR1` (`16 KiB` MPI MMIO, falling back across `0..6` for `4096B` host test windows) and
/// inspects `BAR2` (`64 KiB` Diagnostic MMIO) on LSI `SAS1068` (`1000:0054`).
pub(crate) fn map_mptsas_bars(
    dev: &PciDevice,
) -> Result<(usize, Revocable<IoMem>, u64, Option<Revocable<IoMem>>, u64), KernReturn> {
    let mut chosen = None;
    for bar_idx in [MPTSAS_BAR1_MMIO_INDEX, 0, 2, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= MPTSAS_MIN_MMIO_BYTES {
                chosen = Some((bar_idx, mmio, len as u64));
                break;
            }
        }
    }
    let (bar1_idx, bar1_mmio, bar1_len) = chosen.ok_or(KernReturn::NotSupported)?;

    let mut bar2_len = dev
        .bars
        .get(MPTSAS_BAR2_DIAG_INDEX)
        .and_then(|b| *b)
        .map(|b| b.size_bytes)
        .unwrap_or(0);
    let bar2_mmio = if bar1_idx != MPTSAS_BAR2_DIAG_INDEX {
        match dev.map_bar_mmio(MPTSAS_BAR2_DIAG_INDEX) {
            Ok(mmio) => {
                if bar2_len == 0 {
                    bar2_len = mmio.try_access().map(|io| io.len() as u64).unwrap_or(0);
                }
                Some(mmio)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    Ok((bar1_idx, bar1_mmio, bar1_len, bar2_mmio, bar2_len))
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with QEMU 7.2.22 reset defaults.
pub fn seed_ram_backed_bar1_window(io: &IoMem) -> Result<(), KernReturn> {
    if io.len() < MPTSAS_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    kfail(io.write_u32(MPI_REG_DOORBELL, MPI_IOC_STATE_READY))?;
    kfail(io.write_u32(MPI_REG_HOST_INTERRUPT_STATUS, 0))?;
    kfail(io.write_u32(MPI_REG_HOST_INTERRUPT_MASK, MPI_HIM_POLL_MASK))?;
    kfail(io.write_u32(MPI_REG_REPLY_POST_FIFO, MPI_REPLY_FIFO_EMPTY))
}

/// Heap-allocated `16 KiB` (`Box<[u8; 0x4000]>`) simulated QEMU 7.2.22 `mptsas1068` `BAR1` model.
pub struct SimulatedMptsasBar1 {
    pub regs: Box<[u8; MPTSAS_BAR1_MMIO_BYTES]>,
    pub core: MptsasEngineCore,
}

impl SimulatedMptsasBar1 {
    pub fn new(sas_address: u64, target0_blocks: u64, attached_target_mask: u16) -> Box<Self> {
        let mut sim = Box::new(Self {
            regs: Box::new([0u8; MPTSAS_BAR1_MMIO_BYTES]),
            core: MptsasEngineCore::new(sas_address, target0_blocks, attached_target_mask),
        });
        sim.sync_mirror_regs();
        sim
    }

    fn sync_mirror_regs(&mut self) {
        let db = (((self.core.who_init as u32) << 24) & 0x0700_0000) | self.core.ioc_state;
        self.regs[MPI_REG_DOORBELL..MPI_REG_DOORBELL + 4].copy_from_slice(&db.to_le_bytes());
        self.regs[MPI_REG_HOST_DIAG..MPI_REG_HOST_DIAG + 4]
            .copy_from_slice(&self.core.host_diag.to_le_bytes());
        self.regs[MPI_REG_HOST_INTERRUPT_STATUS..MPI_REG_HOST_INTERRUPT_STATUS + 4]
            .copy_from_slice(&self.core.intr_status.to_le_bytes());
        self.regs[MPI_REG_HOST_INTERRUPT_MASK..MPI_REG_HOST_INTERRUPT_MASK + 4]
            .copy_from_slice(&self.core.intr_mask.to_le_bytes());
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        let val = match off {
            MPI_REG_DOORBELL => self.core.doorbell_read_word(),
            MPI_REG_HOST_DIAG => self.core.host_diag,
            MPI_REG_HOST_INTERRUPT_STATUS => self.core.intr_status,
            MPI_REG_HOST_INTERRUPT_MASK => self.core.intr_mask,
            MPI_REG_REPLY_POST_FIFO => self.core.pop_reply_post(),
            _ => u32::from_le_bytes([
                self.regs[off],
                self.regs[off + 1],
                self.regs[off + 2],
                self.regs[off + 3],
            ]),
        };
        self.sync_mirror_regs();
        Ok(val)
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        match off {
            MPI_REG_DOORBELL => self.core.handle_doorbell_write(val),
            MPI_REG_WRITE_SEQUENCE => self.core.handle_write_sequence(val),
            MPI_REG_HOST_DIAG => {
                if (val & MPI_DIAG_RESET_ADAPTER) != 0 {
                    self.core.reset_unit();
                }
            }
            MPI_REG_HOST_INTERRUPT_STATUS => self.core.handle_his_write(),
            MPI_REG_HOST_INTERRUPT_MASK => self.core.intr_mask = val & MPI_HIM_POLL_MASK,
            MPI_REG_REQUEST_POST_FIFO => self.core.enqueue_request_post(val),
            MPI_REG_REPLY_POST_FIFO => self.core.push_reply_free(val),
            _ => {}
        }
        self.sync_mirror_regs();
        Ok(())
    }

    pub fn service_pending_dma(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        let res = self.core.service_pending_requests(shadow_dma, page_bus_addrs);
        self.sync_mirror_regs();
        res
    }
}

/// Companion hardware emulator state for `from_mmio_for_test` (`4096B` RAM-backed `IoMem`).
pub struct PassiveRamMptsasState {
    pub core: MptsasEngineCore,
}

impl Default for PassiveRamMptsasState {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveRamMptsasState {
    #[inline]
    pub fn new() -> Self {
        Self {
            core: MptsasEngineCore::new(
                MPTSAS_SAS_ADDRESS_DEFAULT,
                MPTSAS_DEFAULT_TARGET0_BLOCKS,
                0x0001,
            ),
        }
    }
}

/// Hardware (`16 KiB` `BAR1` MMIO or `4 KiB` RAM-backed test `IoMem`) or simulated `BAR1` aperture.
pub enum MptsasAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedMptsasBar1>),
}

impl MptsasAperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > MPTSAS_BAR1_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= MPTSAS_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(0);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > MPTSAS_BAR1_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= MPTSAS_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(());
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Synchronizes `PassiveRamMptsasState` with a `4096B` RAM-backed `IoMem` window on MMIO reads/writes.
pub fn sync_passive_ram_write(
    bar1: &mut MptsasAperture,
    pram: &mut PassiveRamMptsasState,
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    off: usize,
    val: u32,
) -> Result<(), KernReturn> {
    match off {
        MPI_REG_DOORBELL => pram.core.handle_doorbell_write(val),
        MPI_REG_WRITE_SEQUENCE => pram.core.handle_write_sequence(val),
        MPI_REG_HOST_DIAG => {
            if (val & MPI_DIAG_RESET_ADAPTER) != 0 {
                pram.core.reset_unit();
            }
        }
        MPI_REG_HOST_INTERRUPT_STATUS => pram.core.handle_his_write(),
        MPI_REG_HOST_INTERRUPT_MASK => pram.core.intr_mask = val & MPI_HIM_POLL_MASK,
        MPI_REG_REQUEST_POST_FIFO => {
            pram.core.enqueue_request_post(val);
            pram.core.service_pending_requests(shadow_dma, page_bus_addrs)?;
        }
        MPI_REG_REPLY_POST_FIFO => pram.core.push_reply_free(val),
        _ => {}
    }
    let db_preview = (((pram.core.who_init as u32) << 24) & 0x0700_0000)
        | pram.core.ioc_state
        | if pram.core.doorbell_mode != 0 { MPI_DOORBELL_USED } else { 0 };
    bar1.write_u32(MPI_REG_DOORBELL, db_preview)?;
    bar1.write_u32(MPI_REG_HOST_INTERRUPT_STATUS, pram.core.intr_status)?;
    bar1.write_u32(MPI_REG_HOST_INTERRUPT_MASK, pram.core.intr_mask)
}

pub fn sync_passive_ram_read(
    bar1: &mut MptsasAperture,
    pram: &mut PassiveRamMptsasState,
    off: usize,
) -> Result<u32, KernReturn> {
    match off {
        MPI_REG_DOORBELL => {
            let v = pram.core.doorbell_read_word();
            bar1.write_u32(MPI_REG_DOORBELL, v)?;
            Ok(v)
        }
        MPI_REG_REPLY_POST_FIFO => {
            let v = pram.core.pop_reply_post();
            bar1.write_u32(MPI_REG_REPLY_POST_FIFO, v)?;
            bar1.write_u32(MPI_REG_HOST_INTERRUPT_STATUS, pram.core.intr_status)?;
            Ok(v)
        }
        _ => bar1.read_u32(off),
    }
}

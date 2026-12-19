#![forbid(unsafe_code)]
//! VMware `PVSCSI` `BAR0` MMIO/simulated aperture and multi-ring DMA hardware state.

use alloc::boxed::Box;
use alloc::vec::Vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn make_init_snap(pci_bus: u8, adapter_resets: u32) -> PvscsiTelemetry {
    PvscsiTelemetry {
        online: true,
        vtd_domain_id: VTD_PVSCSI_DOMAIN_ID,
        pci_bus: if pci_bus == 0 { PVSCSI_SECONDARY_BUS_DEFAULT } else { pci_bus },
        req_ring_slots: PVSCSI_REQ_RING_SLOTS as u32,
        cmp_ring_slots: PVSCSI_CMP_RING_SLOTS as u32,
        iova_base: PVSCSI_DMA_IOVA_BASE,
        adapter_resets,
        inquiry_probes: 0,
        last_host_status: BTSTAT_SUCCESS as u32,
        last_xfer_bytes: 0,
    }
}

pub(crate) fn map_pvscsi_bar0(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>), KernReturn> {
    for bar_idx in [PVSCSI_BAR0_MMIO_INDEX, 1, 2, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            if mmio.try_access().map(|io| io.len()).unwrap_or(0) >= PVSCSI_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

/// Heap-allocated `32 KiB` (`0x8000`) simulated VMware `PVSCSI` `BAR0` MMIO model supporting the
/// full `0x0000..0x8000` register map (`COMMAND`, `COMMAND_DATA`, `COMMAND_STATUS`, `INTR_STATUS`,
/// `INTR_MASK`, `KICK_NON_RW_IO`, `KICK_RW_IO`) on host tests.
pub struct SimulatedPvscsiBar0 {
    regs: [u8; PVSCSI_BAR0_MMIO_BYTES],
    active_cmd: u32,
    cmd_words_written: usize,
    setup_words: [u32; PVSCSI_SETUP_RINGS_CMD_WORDS],
    rings_configured: bool,
    adapter_resets: u32,
    kick_non_rw_count: u64,
    kick_rw_count: u64,
    pub(crate) attached_target_mask: u16,
}

impl SimulatedPvscsiBar0 {
    pub fn new(attached_target_mask: u16) -> Box<Self> {
        Box::new(Self {
            regs: [0u8; PVSCSI_BAR0_MMIO_BYTES],
            active_cmd: 0,
            cmd_words_written: 0,
            setup_words: [0u32; PVSCSI_SETUP_RINGS_CMD_WORDS],
            rings_configured: false,
            adapter_resets: 0,
            kick_non_rw_count: 0,
            kick_rw_count: 0,
            attached_target_mask,
        })
    }

    #[inline]
    fn raw_u32(&self, off: usize) -> u32 {
        let r = &self.regs[off..off + 4];
        u32::from_le_bytes([r[0], r[1], r[2], r[3]])
    }

    #[inline]
    fn set_raw_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.raw_u32(off))
    }

    fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        match off {
            PVSCSI_REG_OFFSET_COMMAND => {
                self.set_raw_u32(off, val);
                self.active_cmd = val;
                self.cmd_words_written = 0;
                if val == PVSCSI_CMD_ADAPTER_RESET {
                    self.rings_configured = false;
                    self.adapter_resets = self.adapter_resets.saturating_add(1);
                    self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, 0);
                    self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_MASK, 0);
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_SUCCEEDED,
                    );
                } else if (PVSCSI_CMD_ISSUE_SCSI..=PVSCSI_CMD_DEVICE_UNPLUG).contains(&val) {
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_SUCCEEDED,
                    );
                } else {
                    self.set_raw_u32(
                        PVSCSI_REG_OFFSET_COMMAND_STATUS,
                        PVSCSI_COMMAND_PROCESSING_FAILED,
                    );
                }
            }
            PVSCSI_REG_OFFSET_COMMAND_DATA => {
                self.set_raw_u32(off, val);
                if self.active_cmd == PVSCSI_CMD_SETUP_RINGS {
                    if self.cmd_words_written < PVSCSI_SETUP_RINGS_CMD_WORDS {
                        self.setup_words[self.cmd_words_written] = val;
                        self.cmd_words_written += 1;
                        if self.cmd_words_written == PVSCSI_SETUP_RINGS_CMD_WORDS {
                            let valid = self.setup_words[0] == PVSCSI_REQ_RING_NUM_PAGES
                                && self.setup_words[1] == PVSCSI_CMP_RING_NUM_PAGES;
                            self.rings_configured = valid;
                            let st = if valid {
                                PVSCSI_COMMAND_PROCESSING_SUCCEEDED
                            } else {
                                PVSCSI_COMMAND_PROCESSING_FAILED
                            };
                            self.set_raw_u32(PVSCSI_REG_OFFSET_COMMAND_STATUS, st);
                        }
                    } else {
                        self.set_raw_u32(
                            PVSCSI_REG_OFFSET_COMMAND_STATUS,
                            PVSCSI_COMMAND_PROCESSING_FAILED,
                        );
                    }
                }
            }
            PVSCSI_REG_OFFSET_INTR_STATUS => {
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur & !val);
            }
            PVSCSI_REG_OFFSET_KICK_NON_RW_IO => {
                self.set_raw_u32(off, val);
                self.kick_non_rw_count = self.kick_non_rw_count.saturating_add(1);
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur | PVSCSI_INTR_CMPL_0);
            }
            PVSCSI_REG_OFFSET_KICK_RW_IO => {
                self.set_raw_u32(off, val);
                self.kick_rw_count = self.kick_rw_count.saturating_add(1);
                let cur = self.raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS);
                self.set_raw_u32(PVSCSI_REG_OFFSET_INTR_STATUS, cur | PVSCSI_INTR_CMPL_0);
            }
            _ => self.set_raw_u32(off, val),
        }
        Ok(())
    }
}

/// Hardware or simulated `BAR0` MMIO aperture for VMware `PVSCSI`.
pub enum PvscsiAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedPvscsiBar0>),
}

impl PvscsiAperture {
    pub(crate) fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub(crate) fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > PVSCSI_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= PVSCSI_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(0);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub(crate) fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > PVSCSI_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= PVSCSI_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(());
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

#[path = "hw_p65.rs"]
mod hw_p65;
pub(crate) use self::hw_p65::*;

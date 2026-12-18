#![forbid(unsafe_code)]

//! Heap-allocated `16 KiB` simulated QEMU 7.2.22 `virtio-9p-pci` (`1af4:1049`) `BAR4` MMIO model.

use crate::consts::*;
use crate::sim::SimP9ServerState;
use alloc::boxed::Box;
use alloc::vec;
use rxnu_mach::KernReturn;

/// Heap-allocated `16 KiB` simulated QEMU 7.2.22 `virtio-9p-pci` (`1af4:1049`) `BAR4` model.
pub struct SimulatedVirtio9pBar4 {
    pub regs: Box<[u8]>,
    pub cfg: Virtio9pConfigWire,
    pub server: SimP9ServerState,
    pub dfselect: u32,
    pub gfselect: u32,
    pub driver_features_lo: u32,
    pub driver_features_hi: u32,
    pub q_select: u16,
    pub q_size: u16,
    pub q_msix: u16,
    pub q_enable: u16,
    pub dev_used_idx: u16,
    pub doorbell_pending: bool,
    pub doorbell_count: u64,
}

impl SimulatedVirtio9pBar4 {
    pub fn new(cfg: Virtio9pConfigWire, attach_lerror: Option<u32>) -> Box<Self> {
        let mut sim = Box::new(Self {
            regs: vec![0u8; VIRTIO_9P_BAR4_MMIO_BYTES].into_boxed_slice(),
            cfg,
            server: SimP9ServerState::new(attach_lerror),
            dfselect: 0,
            gfselect: 0,
            driver_features_lo: 0,
            driver_features_hi: 0,
            q_select: 0,
            q_size: VIRTIO_9P_QUEUE_SIZE_DEFAULT,
            q_msix: VIRTIO_MSI_NO_VECTOR,
            q_enable: 0,
            dev_used_idx: 0,
            doorbell_pending: false,
            doorbell_count: 0,
        });
        sim.reset_common_regs();
        sim.sync_device_cfg_regs(false);
        sim
    }

    fn reset_common_regs(&mut self) {
        self.dfselect = 0;
        self.gfselect = 0;
        self.driver_features_lo = 0;
        self.driver_features_hi = 0;
        self.q_select = 0;
        self.q_size = VIRTIO_9P_QUEUE_SIZE_DEFAULT;
        self.q_msix = VIRTIO_MSI_NO_VECTOR;
        self.q_enable = 0;
        self.dev_used_idx = 0;
        self.doorbell_pending = false;
        self.regs[0..0x40].fill(0);
        self.regs[COMMON_CFG_DF..COMMON_CFG_DF + 4].copy_from_slice(&VIRTIO_9P_QEMU_DF0_DEFAULT.to_le_bytes());
        self.regs[COMMON_CFG_MSIX..COMMON_CFG_MSIX + 2].copy_from_slice(&VIRTIO_MSI_NO_VECTOR.to_le_bytes());
        self.regs[COMMON_CFG_NUMQ..COMMON_CFG_NUMQ + 2].copy_from_slice(&VIRTIO_9P_QEMU_NUM_QUEUES.to_le_bytes());
        self.regs[COMMON_CFG_Q_SIZE..COMMON_CFG_Q_SIZE + 2].copy_from_slice(&self.q_size.to_le_bytes());
        self.regs[COMMON_CFG_Q_MSIX..COMMON_CFG_Q_MSIX + 2].copy_from_slice(&self.q_msix.to_le_bytes());
        self.regs[VIRTIO_9P_ISR_CFG_OFFSET] = 0;
    }

    pub fn sync_device_cfg_regs(&mut self, bump_cfggen: bool) {
        let enc = self.cfg.encode();
        self.regs[VIRTIO_9P_DEVICE_CFG_OFFSET..VIRTIO_9P_DEVICE_CFG_OFFSET + Virtio9pConfigWire::SIZE]
            .copy_from_slice(&enc);
        if bump_cfggen {
            self.regs[COMMON_CFG_CFGGEN] = self.regs[COMMON_CFG_CFGGEN].wrapping_add(1);
        }
    }

    pub fn read_u8(&mut self, off: usize) -> Result<u8, KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let val = self.regs[off];
        if off == VIRTIO_9P_ISR_CFG_OFFSET { self.regs[VIRTIO_9P_ISR_CFG_OFFSET] = 0; }
        Ok(val)
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        if off == COMMON_CFG_STATUS {
            if val == 0 {
                self.reset_common_regs();
            } else if (val & VIRTIO_STATUS_FEATURES_OK) != 0
                && (self.driver_features_hi & VIRTIO_F_VERSION_1_HI) == 0
            {
                self.regs[COMMON_CFG_STATUS] = val & !VIRTIO_STATUS_FEATURES_OK;
            } else {
                self.regs[COMMON_CFG_STATUS] = val;
            }
            return Ok(());
        }
        self.regs[off] = val;
        Ok(())
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        Ok(u16::from_le_bytes([self.regs[off], self.regs[off + 1]]))
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 2].copy_from_slice(&val.to_le_bytes());
        match off {
            COMMON_CFG_Q_SELECT => {
                self.q_select = val;
                let (qs, qm, qe) = if val == 0 {
                    (self.q_size, self.q_msix, self.q_enable)
                } else {
                    (0, VIRTIO_MSI_NO_VECTOR, 0)
                };
                self.regs[COMMON_CFG_Q_SIZE..COMMON_CFG_Q_SIZE + 2].copy_from_slice(&qs.to_le_bytes());
                self.regs[COMMON_CFG_Q_MSIX..COMMON_CFG_Q_MSIX + 2].copy_from_slice(&qm.to_le_bytes());
                self.regs[COMMON_CFG_Q_ENABLE..COMMON_CFG_Q_ENABLE + 2].copy_from_slice(&qe.to_le_bytes());
                self.regs[COMMON_CFG_Q_NOFF..COMMON_CFG_Q_NOFF + 2].copy_from_slice(&0u16.to_le_bytes());
            }
            COMMON_CFG_Q_SIZE if self.q_select == 0 && val > 0 && val <= VIRTIO_9P_QUEUE_SIZE_DEFAULT => {
                self.q_size = val;
            }
            COMMON_CFG_Q_MSIX if self.q_select == 0 => self.q_msix = val,
            COMMON_CFG_Q_ENABLE if self.q_select == 0 => self.q_enable = val,
            _ if off >= VIRTIO_9P_NOTIFY_CFG_OFFSET && val == VIRTIO_9P_VQ_REQUESTS => {
                self.doorbell_count = self.doorbell_count.saturating_add(1);
                self.doorbell_pending = true;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        match off {
            COMMON_CFG_DFSELECT => {
                self.dfselect = val;
                let df = match val {
                    0 => VIRTIO_9P_QEMU_DF0_DEFAULT,
                    1 => VIRTIO_9P_QEMU_DF1_DEFAULT,
                    _ => 0,
                };
                self.regs[COMMON_CFG_DF..COMMON_CFG_DF + 4].copy_from_slice(&df.to_le_bytes());
            }
            COMMON_CFG_GFSELECT => {
                self.gfselect = val;
                let gf = match val {
                    0 => self.driver_features_lo,
                    1 => self.driver_features_hi,
                    _ => 0,
                };
                self.regs[COMMON_CFG_GF..COMMON_CFG_GF + 4].copy_from_slice(&gf.to_le_bytes());
            }
            COMMON_CFG_GF => {
                if self.gfselect == 0 {
                    self.driver_features_lo = val;
                } else if self.gfselect == 1 {
                    self.driver_features_hi = val;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

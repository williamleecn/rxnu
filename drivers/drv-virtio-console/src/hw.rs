//! VirtIO-Console split-virtqueue DMA rings, control queue protocol, and device config helpers.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct SplitVirtqueueDma {
    pub(crate) ring_dma: DmaCoherent<[u8; VIRTIO_CONSOLE_PAGE_BYTES]>,
    pub(crate) ring_io: IoMem,
    pub(crate) buf_dma: DmaCoherent<[u8; VIRTIO_CONSOLE_PAGE_BYTES]>,
    pub(crate) buf_io: IoMem,
    pub(crate) ring_iova_off: u64,
    pub(crate) buf_iova_off: u64,
    pub(crate) buf_dev_addr: u64,
    pub(crate) qsize: u16,
    pub(crate) notify_off: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) avail_idx: u16,
}

impl SplitVirtqueueDma {
    pub(crate) fn alloc(ring_iova_off: u64, buf_iova_off: u64) -> Result<Self, KernReturn> {
        let ring_dma = DmaCoherent::<[u8; VIRTIO_CONSOLE_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ring_io = kfail(IoMem::from_phys_range(ring_dma.iova(), VIRTIO_CONSOLE_PAGE_BYTES))?;
        let buf_dma = DmaCoherent::<[u8; VIRTIO_CONSOLE_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let buf_io = kfail(IoMem::from_phys_range(buf_dma.iova(), VIRTIO_CONSOLE_PAGE_BYTES))?;
        Ok(Self {
            ring_dma,
            ring_io,
            buf_dma,
            buf_io,
            ring_iova_off,
            buf_iova_off,
            buf_dev_addr: 0,
            qsize: 0,
            notify_off: 0,
            last_used_idx: 0,
            avail_idx: 0,
        })
    }

    pub(crate) fn map_into_vtd(
        &self,
        domain: &VtdDomain,
        dev_writes_buf: bool,
    ) -> Result<(), KernReturn> {
        let ring_va = VIRTIO_CONSOLE_IOVA_BASE + self.ring_iova_off;
        let buf_va = VIRTIO_CONSOLE_IOVA_BASE + self.buf_iova_off;
        kfail(domain.map_iova_4k(ring_va, self.ring_dma.iova(), true, true))?;
        kfail(domain.map_iova_4k(buf_va, self.buf_dma.iova(), !dev_writes_buf, dev_writes_buf))
    }

    pub(crate) fn enable_on_device(
        &mut self,
        mmio: &IoMem,
        c_off: usize,
        q_idx: u16,
        iova_active: bool,
    ) -> Result<bool, KernReturn> {
        let ring_addr = if iova_active {
            VIRTIO_CONSOLE_IOVA_BASE + self.ring_iova_off
        } else {
            self.ring_dma.iova()
        };
        self.buf_dev_addr = if iova_active {
            VIRTIO_CONSOLE_IOVA_BASE + self.buf_iova_off
        } else {
            self.buf_dma.iova()
        };
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SELECT, q_idx))?;
        let max_sz = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_SIZE))?;
        if max_sz == 0 {
            return Ok(false);
        }
        let q_size = max_sz.min(CONSOLE_QUEUE_SIZE);
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size))?;
        let noff = kfail(mmio.read_u16(c_off + COMMON_CFG_Q_NOFF))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_DESCLO, ring_addr))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_AVAILLO, ring_addr + VRING_AVAIL_OFF))?;
        kfail(mmio.write_u64(c_off + COMMON_CFG_Q_USEDLO, ring_addr + VRING_USED_OFF))?;
        kfail(mmio.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1))?;
        self.qsize = q_size;
        self.notify_off = noff;
        Ok(true)
    }

    fn write_desc(&self, slot: usize, addr: u64, len: u32, flags: u16) -> Result<(), KernReturn> {
        let d = slot * VRING_DESC_STRIDE;
        kfail(self.ring_io.write_u64(d, addr))?;
        kfail(self.ring_io.write_u32(d + 8, len))?;
        kfail(self.ring_io.write_u16(d + 12, flags))?;
        kfail(self.ring_io.write_u16(d + 14, 0))
    }

    pub(crate) fn prepost_rx_slots(
        &mut self,
        slots: usize,
        slot_bytes: usize,
    ) -> Result<(), KernReturn> {
        for slot in 0..slots {
            let addr = self.buf_dev_addr + ((slot * slot_bytes) as u64);
            self.write_desc(slot, addr, slot_bytes as u32, VRING_DESC_F_WRITE)?;
            kfail(self.ring_io.write_u16(VRING_AVAIL_RING_OFF + slot * 2, slot as u16))?;
        }
        self.avail_idx = slots as u16;
        kfail(self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx))
    }

    pub(crate) fn repost_rx_slot(&mut self, slot: usize) {
        if self.qsize == 0 {
            return;
        }
        let ring_slot = (self.avail_idx % self.qsize) as usize;
        let _ = self.ring_io.write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, slot as u16);
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        let _ = self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx);
    }

    pub(crate) fn publish_tx_slot(
        &mut self,
        slot: usize,
        slot_stride: usize,
        payload: &[u8],
    ) -> Result<(), KernReturn> {
        let in_page_off = slot * slot_stride;
        for (i, &b) in payload.iter().enumerate() {
            kfail(self.buf_io.write_u8(in_page_off + i, b))?;
        }
        let addr = self.buf_dev_addr + (in_page_off as u64);
        self.write_desc(slot, addr, payload.len() as u32, 0)?;
        let ring_slot = (self.avail_idx % self.qsize) as usize;
        kfail(self.ring_io.write_u16(VRING_AVAIL_RING_OFF + ring_slot * 2, slot as u16))?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        kfail(self.ring_io.write_u16(VRING_AVAIL_IDX_OFF, self.avail_idx))?;
        fence(Ordering::SeqCst);
        Ok(())
    }
}

pub(crate) struct VirtioConsoleHwState {
    pub(crate) common_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) dev_bar_mmio: Option<Revocable<IoMem>>,
    pub(crate) dev_cfg_off: usize,
    pub(crate) dev_cfg_len: usize,
    pub(crate) notify_base_off: usize,
    pub(crate) notify_mult: usize,
    pub(crate) port0_rx: SplitVirtqueueDma,
    pub(crate) port0_tx: SplitVirtqueueDma,
    pub(crate) ctrl_rx: SplitVirtqueueDma,
    pub(crate) ctrl_tx: SplitVirtqueueDma,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) emerg_write_supported: bool,
    pub(crate) ctrl_queues_active: bool,
    pub(crate) tx_rotator: ConsoleTxRotator,
    pub(crate) snap: VirtioConsoleTelemetry,
}

impl VirtioConsoleHwState {
    pub(crate) fn ring_doorbell(&self, q_notify_off: u16, q_idx: u16) -> Result<(), KernReturn> {
        let off = self.notify_base_off + (q_notify_off as usize) * self.notify_mult;
        let mmio = self.notify_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u16(off, q_idx))
    }

    pub(crate) fn submit_ctrl_tx(&mut self, msg: VirtioConsoleControl) -> bool {
        if !self.ctrl_queues_active || self.ctrl_tx.qsize == 0 {
            return false;
        }
        if let Ok(used) = self.ctrl_tx.ring_io.read_u16(VRING_USED_IDX_OFF) {
            self.ctrl_tx.last_used_idx = used;
        }
        if (self.ctrl_tx.avail_idx.wrapping_sub(self.ctrl_tx.last_used_idx) as usize)
            >= CONSOLE_CTRL_TX_SLOTS
        {
            return false;
        }
        let slot = (self.ctrl_tx.avail_idx as usize) % CONSOLE_CTRL_TX_SLOTS;
        if self
            .ctrl_tx
            .publish_tx_slot(slot, CONSOLE_CTRL_SLOT_BYTES, &msg.encode())
            .is_err()
            || self.ring_doorbell(self.ctrl_tx.notify_off, VQ_CTRL_TX).is_err()
        {
            return false;
        }
        for _ in 0..CONSOLE_CTRL_POLL_SPINS {
            fence(Ordering::SeqCst);
            if let Ok(used_idx) = self.ctrl_tx.ring_io.read_u16(VRING_USED_IDX_OFF) {
                if used_idx != self.ctrl_tx.last_used_idx {
                    self.ctrl_tx.last_used_idx = used_idx;
                    break;
                }
            }
            core::hint::spin_loop();
        }
        self.snap.ctrl_events = self.snap.ctrl_events.saturating_add(1);
        true
    }

    pub(crate) fn drain_ctrl_rx(&mut self) -> usize {
        if !self.ctrl_queues_active || self.ctrl_rx.qsize == 0 {
            return 0;
        }
        let mut handled = 0usize;
        let mut replies: Vec<VirtioConsoleControl> = Vec::new();
        for _ in 0..CONSOLE_CTRL_RX_SLOTS {
            fence(Ordering::SeqCst);
            let Ok(used_idx) = self.ctrl_rx.ring_io.read_u16(VRING_USED_IDX_OFF) else {
                break;
            };
            if used_idx == self.ctrl_rx.last_used_idx {
                break;
            }
            let used_slot = (self.ctrl_rx.last_used_idx % self.ctrl_rx.qsize) as usize;
            let elem_off = VRING_USED_RING_OFF + used_slot * VRING_USED_ELEM_STRIDE;
            let desc_id = self.ctrl_rx.ring_io.read_u32(elem_off).unwrap_or(0) as usize;
            let total_len = self.ctrl_rx.ring_io.read_u32(elem_off + 4).unwrap_or(0) as usize;
            self.ctrl_rx.last_used_idx = self.ctrl_rx.last_used_idx.wrapping_add(1);

            let rx_slot = desc_id % CONSOLE_CTRL_RX_SLOTS;
            let buf_off = rx_slot * CONSOLE_CTRL_SLOT_BYTES;
            if total_len >= VirtioConsoleControl::SIZE {
                let mut hdr_raw = [0u8; VirtioConsoleControl::SIZE];
                for (i, dst) in hdr_raw.iter_mut().enumerate() {
                    *dst = self.ctrl_rx.buf_io.read_u8(buf_off + i).unwrap_or(0);
                }
                if let Some(ctrl) = VirtioConsoleControl::decode(&hdr_raw) {
                    self.snap.ctrl_events = self.snap.ctrl_events.saturating_add(1);
                    handled += 1;
                    match ctrl.event {
                        VIRTIO_CONSOLE_DEVICE_ADD => {
                            replies.push(VirtioConsoleControl::new(
                                ctrl.id,
                                VIRTIO_CONSOLE_PORT_READY,
                                1,
                            ));
                            replies.push(VirtioConsoleControl::new(
                                ctrl.id,
                                VIRTIO_CONSOLE_PORT_OPEN,
                                1,
                            ));
                        }
                        VIRTIO_CONSOLE_CONSOLE_PORT => {
                            replies.push(VirtioConsoleControl::new(
                                ctrl.id,
                                VIRTIO_CONSOLE_PORT_OPEN,
                                1,
                            ));
                        }
                        VIRTIO_CONSOLE_RESIZE
                            if total_len >= VirtioConsoleControl::SIZE + VirtioConsoleResize::SIZE =>
                        {
                            let mut rsz_raw = [0u8; VirtioConsoleResize::SIZE];
                            for (i, dst) in rsz_raw.iter_mut().enumerate() {
                                let off = buf_off + VirtioConsoleControl::SIZE + i;
                                *dst = self.ctrl_rx.buf_io.read_u8(off).unwrap_or(0);
                            }
                            if let Some(rsz) = VirtioConsoleResize::decode(&rsz_raw) {
                                if rsz.cols > 0 {
                                    self.snap.cols = rsz.cols;
                                }
                                if rsz.rows > 0 {
                                    self.snap.rows = rsz.rows;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            self.ctrl_rx.repost_rx_slot(rx_slot);
            let _ = self.ring_doorbell(self.ctrl_rx.notify_off, VQ_CTRL_RX);
        }
        for reply in replies {
            let _ = self.submit_ctrl_tx(reply);
        }
        handled
    }
}

pub(crate) fn read_console_device_cfg(
    dmmio_opt: Option<&IoMem>,
    d_off: usize,
    d_len: usize,
    has_size_feat: bool,
    has_multiport_feat: bool,
) -> (u16, u16, u32) {
    let mut cols = DEFAULT_CONSOLE_COLS;
    let mut rows = DEFAULT_CONSOLE_ROWS;
    let mut max_ports = if has_multiport_feat {
        DEFAULT_CONSOLE_MAX_PORTS
    } else {
        1
    };
    if let Some(dmmio) = dmmio_opt {
        if has_size_feat && d_len >= CFG_ROWS_OFFSET + 2 {
            let raw_cols = dmmio.read_u16(d_off + CFG_COLS_OFFSET).unwrap_or(0);
            let raw_rows = dmmio.read_u16(d_off + CFG_ROWS_OFFSET).unwrap_or(0);
            if raw_cols > 0 {
                cols = raw_cols;
            }
            if raw_rows > 0 {
                rows = raw_rows;
            }
        }
        if has_multiport_feat && d_len >= CFG_MAX_NR_PORTS_OFFSET + 4 {
            let raw_ports = dmmio.read_u32(d_off + CFG_MAX_NR_PORTS_OFFSET).unwrap_or(0);
            if raw_ports > 0 {
                max_ports = raw_ports;
            }
        }
    }
    (cols, rows, max_ports)
}

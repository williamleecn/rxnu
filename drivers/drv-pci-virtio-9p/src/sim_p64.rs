#![forbid(unsafe_code)]

//! `Virtio9pAperture` (`16 KiB` `BAR4` / `4 KiB` Host `IoMem` vs. Simulated), Compact `4096`-Byte
//! Host `IoMem` Seeder, and Split Virtqueue `0` Ring Processor (extracted from `sim.rs`).

use alloc::boxed::Box;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use super::{kfail, ShadowDmaPages, SimP9ServerState, SimulatedVirtio9pBar4};
use crate::consts::*;

/// Hardware (`16 KiB` `BAR4` / `4 KiB` host `IoMem`) or simulated `BAR4` MMIO aperture.
pub enum Virtio9pAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedVirtio9pBar4>),
}

impl Virtio9pAperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u8(&mut self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u8(off))
            }
            Self::Simulated(s) => s.read_u8(off),
        }
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u8(off, val))
            }
            Self::Simulated(s) => s.write_u8(off, val),
        }
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u16(off))
            }
            Self::Simulated(s) => s.read_u16(off),
        }
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u16(off, val))
            }
            Self::Simulated(s) => s.write_u16(off, val),
        }
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with VirtIO 1.2 `COMMON_CFG`
/// (`+0x0000`), `ISR_CFG` (`+0x0100`), `virtio_9p_config` (`+0x0200`), and `NOTIFY_CFG` (`+0x0300`).
pub fn seed_compact_4k_bar4_window(
    io: &IoMem,
    cfg: &Virtio9pConfigWire,
    device_off: usize,
    notify_off: usize,
) -> Result<(), KernReturn> {
    if io.len() < VIRTIO_9P_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    kfail(io.write_u32(COMMON_CFG_DF, VIRTIO_9P_QEMU_DF1_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    kfail(io.write_u16(COMMON_CFG_NUMQ, VIRTIO_9P_QEMU_NUM_QUEUES))?;
    kfail(io.write_u16(COMMON_CFG_Q_SIZE, VIRTIO_9P_QUEUE_SIZE_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_Q_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    let raw_cfg = cfg.encode();
    for (idx, &b) in raw_cfg.iter().enumerate() {
        kfail(io.write_u8(device_off + idx, b))?;
    }
    kfail(io.write_u16(notify_off, VIRTIO_9P_NOTIFY_DOORBELL_IDLE))
}

/// Processes pending Split Virtqueue `0` 2-descriptor `9P2000.L` RPC chains in `shadow_dma`.
pub fn process_shadow_virtqueue0(
    shadow_dma: &mut ShadowDmaPages,
    page3_bus_addr: u64,
    q_size: u16,
    dev_used_idx: &mut u16,
    server: &mut SimP9ServerState,
) -> Result<usize, KernReturn> {
    if q_size < 2 {
        return Err(KernReturn::NotSupported);
    }
    let avail_idx = u16::from_le_bytes([
        shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF],
        shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF + 1],
    ]);
    let mut processed = 0usize;
    while *dev_used_idx != avail_idx && processed < (q_size as usize) {
        let a_off = VRING_AVAIL_RING_OFF + ((*dev_used_idx % q_size) as usize) * 2;
        if a_off + 2 > VIRTIO_9P_DMA_PAGE_BYTES {
            return Err(KernReturn::Failure);
        }
        let head = u16::from_le_bytes([
            shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][a_off],
            shadow_dma[VIRTIO_9P_DMA_AVAIL_PAGE_IDX][a_off + 1],
        ]);
        if head >= q_size {
            return Err(KernReturn::Failure);
        }

        let d0 = &shadow_dma[VIRTIO_9P_DMA_DESC_PAGE_IDX]
            [(head as usize) * 16..(head as usize) * 16 + 16];
        let req_addr =
            u64::from_le_bytes([d0[0], d0[1], d0[2], d0[3], d0[4], d0[5], d0[6], d0[7]]);
        let req_len = u32::from_le_bytes([d0[8], d0[9], d0[10], d0[11]]) as usize;
        let flags0 = u16::from_le_bytes([d0[12], d0[13]]);
        let next0 = u16::from_le_bytes([d0[14], d0[15]]);
        if (flags0 & VRING_DESC_F_NEXT) == 0
            || (flags0 & VRING_DESC_F_WRITE) != 0
            || req_len < P9_HEADER_BYTES
            || next0 >= q_size
        {
            return Err(KernReturn::Failure);
        }

        let d1 = &shadow_dma[VIRTIO_9P_DMA_DESC_PAGE_IDX]
            [(next0 as usize) * 16..(next0 as usize) * 16 + 16];
        let resp_addr =
            u64::from_le_bytes([d1[0], d1[1], d1[2], d1[3], d1[4], d1[5], d1[6], d1[7]]);
        let resp_len = u32::from_le_bytes([d1[8], d1[9], d1[10], d1[11]]) as usize;
        let flags1 = u16::from_le_bytes([d1[12], d1[13]]);
        if (flags1 & VRING_DESC_F_WRITE) == 0 || resp_len < P9_HEADER_BYTES {
            return Err(KernReturn::Failure);
        }

        let req_off = req_addr
            .checked_sub(page3_bus_addr)
            .map(|v| v as usize)
            .ok_or(KernReturn::Failure)?;
        let resp_off = resp_addr
            .checked_sub(page3_bus_addr)
            .map(|v| v as usize)
            .ok_or(KernReturn::Failure)?;
        if req_off.saturating_add(req_len) > VIRTIO_9P_DMA_PAGE_BYTES
            || resp_off.saturating_add(resp_len) > VIRTIO_9P_DMA_PAGE_BYTES
        {
            return Err(KernReturn::Failure);
        }

        let mut req_copy = [0u8; VIRTIO_9P_REQ_MAX_BYTES];
        let copy_in = req_len.min(VIRTIO_9P_REQ_MAX_BYTES);
        req_copy[..copy_in].copy_from_slice(
            &shadow_dma[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX][req_off..req_off + copy_in],
        );

        let written = server
            .handle_pdu(
                &req_copy[..copy_in],
                &mut shadow_dma[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX][resp_off..resp_off + resp_len],
            )
            .ok_or(KernReturn::Failure)?;

        let u_off =
            VRING_USED_RING_OFF + ((*dev_used_idx % q_size) as usize) * VRING_USED_ELEM_STRIDE;
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][u_off..u_off + 4]
            .copy_from_slice(&(head as u32).to_le_bytes());
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][u_off + 4..u_off + 8]
            .copy_from_slice(&(written as u32).to_le_bytes());
        *dev_used_idx = dev_used_idx.wrapping_add(1);
        shadow_dma[VIRTIO_9P_DMA_USED_PAGE_IDX][VRING_USED_IDX_OFF..VRING_USED_IDX_OFF + 2]
            .copy_from_slice(&dev_used_idx.to_le_bytes());
        processed += 1;
    }
    Ok(processed)
}

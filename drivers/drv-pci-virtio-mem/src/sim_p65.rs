#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `sim.rs`.

use super::*;

/// Hardware (`16 KiB` `BAR4` / `4 KiB` host `IoMem`) or simulated `BAR4` MMIO aperture.
pub enum VirtioMemAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedVirtioMemBar4>),
}

impl VirtioMemAperture {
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

    pub fn read_u64(&self, off: usize) -> Result<u64, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 7) != 0 || off + 8 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u64(off))
            }
            Self::Simulated(s) => s.read_u64(off),
        }
    }
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with VirtIO 1.2 `COMMON_CFG`
/// (`+0x0000`), `ISR_CFG` (`+0x0100`), `56B` `virtio_mem_config` (`+0x0200`), and `NOTIFY_CFG` (`+0x0300`).
pub fn seed_compact_4k_bar4_window(
    io: &IoMem,
    cfg: &VirtioMemConfigWire,
) -> Result<(), KernReturn> {
    if io.len() < VIRTIO_MEM_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    kfail(io.write_u32(COMMON_CFG_DF, VIRTIO_MEM_QEMU_DF1_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    kfail(io.write_u16(COMMON_CFG_NUMQ, VIRTIO_MEM_QEMU_NUM_QUEUES))?;
    kfail(io.write_u16(COMMON_CFG_Q_SIZE, VIRTIO_MEM_QUEUE_SIZE_DEFAULT))?;
    kfail(io.write_u16(COMMON_CFG_Q_MSIX, VIRTIO_MSI_NO_VECTOR))?;
    let raw_cfg = cfg.encode();
    for off in (0..VIRTIO_MEM_CONFIG_BYTES).step_by(4) {
        let w = u32::from_le_bytes([
            raw_cfg[off],
            raw_cfg[off + 1],
            raw_cfg[off + 2],
            raw_cfg[off + 3],
        ]);
        kfail(io.write_u32(VIRTIO_MEM_COMPACT_4K_DEVICE_CFG_OFFSET + off, w))?;
    }
    kfail(io.write_u16(
        VIRTIO_MEM_COMPACT_4K_NOTIFY_CFG_OFFSET,
        VIRTIO_MEM_NOTIFY_DOORBELL_IDLE,
    ))
}

/// Processes pending Split Virtqueue `0` (`guest-request`) 2-descriptor chains in `shadow_dma`.
pub fn process_shadow_virtqueue0(
    shadow_dma: &mut ShadowDmaPages,
    page3_bus_addr: u64,
    q_size: u16,
    dev_used_idx: &mut u16,
    cfg: &mut VirtioMemConfigWire,
    plugged_bitmap: &mut [u64],
) -> Result<usize, KernReturn> {
    if q_size < 2 {
        return Err(KernReturn::NotSupported);
    }
    let avail_idx = u16::from_le_bytes([
        shadow_dma[VIRTIO_MEM_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF],
        shadow_dma[VIRTIO_MEM_DMA_AVAIL_PAGE_IDX][VRING_AVAIL_IDX_OFF + 1],
    ]);
    let mut processed = 0usize;
    while *dev_used_idx != avail_idx && processed < (q_size as usize) {
        let a_off = VRING_AVAIL_RING_OFF + ((*dev_used_idx % q_size) as usize) * 2;
        if a_off + 2 > VIRTIO_MEM_DMA_PAGE_BYTES {
            return Err(KernReturn::Failure);
        }
        let head = u16::from_le_bytes([
            shadow_dma[VIRTIO_MEM_DMA_AVAIL_PAGE_IDX][a_off],
            shadow_dma[VIRTIO_MEM_DMA_AVAIL_PAGE_IDX][a_off + 1],
        ]);
        if head >= q_size {
            return Err(KernReturn::Failure);
        }

        let d0 = &shadow_dma[VIRTIO_MEM_DMA_DESC_PAGE_IDX]
            [(head as usize) * 16..(head as usize) * 16 + 16];
        let req_addr = u64::from_le_bytes([d0[0], d0[1], d0[2], d0[3], d0[4], d0[5], d0[6], d0[7]]);
        let req_len = u32::from_le_bytes([d0[8], d0[9], d0[10], d0[11]]) as usize;
        let flags0 = u16::from_le_bytes([d0[12], d0[13]]);
        let next0 = u16::from_le_bytes([d0[14], d0[15]]);
        if (flags0 & VRING_DESC_F_NEXT) == 0
            || (flags0 & VRING_DESC_F_WRITE) != 0
            || req_len < VIRTIO_MEM_REQ_BYTES
            || next0 >= q_size
        {
            return Err(KernReturn::Failure);
        }

        let d1 = &shadow_dma[VIRTIO_MEM_DMA_DESC_PAGE_IDX]
            [(next0 as usize) * 16..(next0 as usize) * 16 + 16];
        let resp_addr =
            u64::from_le_bytes([d1[0], d1[1], d1[2], d1[3], d1[4], d1[5], d1[6], d1[7]]);
        let resp_len = u32::from_le_bytes([d1[8], d1[9], d1[10], d1[11]]) as usize;
        let flags1 = u16::from_le_bytes([d1[12], d1[13]]);
        if (flags1 & VRING_DESC_F_WRITE) == 0 || resp_len < VIRTIO_MEM_RESP_BYTES {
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
        if req_off.saturating_add(VIRTIO_MEM_REQ_BYTES) > VIRTIO_MEM_DMA_PAGE_BYTES
            || resp_off.saturating_add(VIRTIO_MEM_RESP_BYTES) > VIRTIO_MEM_DMA_PAGE_BYTES
        {
            return Err(KernReturn::Failure);
        }

        let req = VirtioMemReqWire::decode(
            &shadow_dma[VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX][req_off..req_off + VIRTIO_MEM_REQ_BYTES],
        )
        .ok_or(KernReturn::Failure)?;
        let resp = eval_qemu_virtio_mem_req(&req, cfg, plugged_bitmap);
        shadow_dma[VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX][resp_off..resp_off + VIRTIO_MEM_RESP_BYTES]
            .copy_from_slice(&resp.encode());

        let u_off =
            VRING_USED_RING_OFF + ((*dev_used_idx % q_size) as usize) * VRING_USED_ELEM_STRIDE;
        shadow_dma[VIRTIO_MEM_DMA_USED_PAGE_IDX][u_off..u_off + 4]
            .copy_from_slice(&(head as u32).to_le_bytes());
        shadow_dma[VIRTIO_MEM_DMA_USED_PAGE_IDX][u_off + 4..u_off + 8]
            .copy_from_slice(&(VIRTIO_MEM_RESP_BYTES as u32).to_le_bytes());
        *dev_used_idx = dev_used_idx.wrapping_add(1);
        shadow_dma[VIRTIO_MEM_DMA_USED_PAGE_IDX][VRING_USED_IDX_OFF..VRING_USED_IDX_OFF + 2]
            .copy_from_slice(&dev_used_idx.to_le_bytes());
        processed += 1;
    }
    Ok(processed)
}

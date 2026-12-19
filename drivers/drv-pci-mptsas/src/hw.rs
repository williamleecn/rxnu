#![forbid(unsafe_code)]

//! LSI `SAS1068` Fusion-MPT hardware state, MPI Doorbell handshake, and `SGESimple64` DMA engine.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::sim::{
    sync_passive_ram_read, sync_passive_ram_write, MptsasAperture, PassiveRamMptsasState,
    ShadowDmaPages,
};

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct CompletedMpiReply {
    pub(super) ioc_status: u16,
    pub(super) scsi_status: u8,
    pub(super) scsi_state: u8,
    pub(super) msg_context: u32,
}

pub(crate) struct MptsasHwState {
    pub(crate) bar1: MptsasAperture,
    pub(crate) _bar2_diag: Option<Revocable<IoMem>>,
    pub(crate) bar1_len_bytes: u64,
    pub(crate) bar2_diag_len_bytes: u64,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; MPTSAS_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; MPTSAS_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) passive_ram: Option<PassiveRamMptsasState>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; MPTSAS_DMA_PAGES],
    pub(crate) req_slot: usize,
    pub(crate) cmd_seq: u32,
    pub(crate) last_reply_slot: usize,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: MptsasTelemetry,
}

impl MptsasHwState {
    pub(crate) fn write_dma_page(
        &mut self,
        page: usize,
        off: usize,
        src: &[u8],
    ) -> Result<(), KernReturn> {
        if page >= MPTSAS_DMA_PAGES || off.saturating_add(src.len()) > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() {
                kfail(ios[page].write_u8(off + i, b))?;
            }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(
        &self,
        page: usize,
        off: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if page >= MPTSAS_DMA_PAGES || off.saturating_add(dst.len()) > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() {
                *byte = kfail(ios[page].read_u8(off + i))?;
            }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    pub(super) fn clear_dma_range(&mut self, page: usize, off: usize, len: usize) -> Result<(), KernReturn> {
        if page >= MPTSAS_DMA_PAGES || off.saturating_add(len) > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let zeros = [0u8; 64];
        let mut cur = 0usize;
        while cur < len {
            let step = (len - cur).min(zeros.len());
            self.write_dma_page(page, off + cur, &zeros[..step])?;
            cur += step;
        }
        Ok(())
    }

    pub(super) fn mmio_write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        fence(Ordering::SeqCst);
        self.bar1.write_u32(off, val)?;
        if let (MptsasAperture::Simulated(ref mut sim), Some(ref mut shadow)) =
            (&mut self.bar1, &mut self.shadow_dma)
        {
            if off == MPI_REG_REQUEST_POST_FIFO {
                sim.service_pending_dma(shadow, &self.page_bus_addrs)?;
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) =
            (&mut self.passive_ram, &mut self.shadow_dma)
        {
            sync_passive_ram_write(&mut self.bar1, pram, shadow, &self.page_bus_addrs, off, val)?;
        }
        Ok(())
    }

    pub(crate) fn mmio_read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if let Some(ref mut pram) = self.passive_ram {
            sync_passive_ram_read(&mut self.bar1, pram, off)
        } else {
            self.bar1.read_u32(off)
        }
    }

    pub(super) fn next_msg_context(&mut self, probe_tag: u64) -> u32 {
        self.cmd_seq = self.cmd_seq.wrapping_add(1).max(1);
        let tag_mix = ((probe_tag as u32) ^ ((probe_tag >> 32) as u32)) & 0x0000_FF00;
        let ctx = (MPTSAS_MSG_CONTEXT_MAGIC | (self.cmd_seq & 0x0000_00FF) | tag_mix)
            & MPI_CONTEXT_REPLY_MASK;
        if ctx == 0 { 1 } else { ctx }
    }

    pub(super) fn alloc_req_slot(&mut self) -> (usize, u32) {
        let slot = self.req_slot;
        self.req_slot = (self.req_slot + 1) % MPTSAS_REQ_POOL_SLOTS;
        let req_iova = self.page_bus_addrs[MPTSAS_DMA_REQ_PAGE_IDX]
            + ((slot * MPTSAS_REQ_FRAME_BYTES) as u64);
        (slot, (req_iova & 0xFFFF_FFFF) as u32)
    }

    pub(super) fn stage_req_slot(&mut self, slot: usize, encoded: &[u8]) -> Result<(), KernReturn> {
        if slot >= MPTSAS_REQ_POOL_SLOTS || encoded.len() > MPTSAS_REQ_FRAME_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut frame = [0u8; MPTSAS_REQ_FRAME_BYTES];
        frame[..encoded.len()].copy_from_slice(encoded);
        self.write_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, slot * MPTSAS_REQ_FRAME_BYTES, &frame)
    }

    /// Executes Fusion-MPT `IOC_INIT` (`0x02`) via `DOORBELL` (`+0x00`) Handshake (`0x420B_0000`),
    /// transitioning `DOORBELL` state from `READY (0x1000_0000)` to `OPERATIONAL (0x2000_0000)`.
    pub(super) fn execute_handshake_ioc_init(&mut self) -> Result<u32, KernReturn> {
        let ctx = self.next_msg_context(0);
        let mut init_req = MpiIocInitReqWire::new_default(ctx);
        init_req.host_mfa_high_addr = (self.page_bus_addrs[MPTSAS_DMA_REQ_PAGE_IDX] >> 32) as u32;
        init_req.sense_buffer_high_addr =
            (self.page_bus_addrs[MPTSAS_DMA_SENSE_PAGE_IDX] >> 32) as u32;

        self.stage_req_slot(0, &init_req.encode())?;
        let hs_cmd = MPI_DOORBELL_FUNCTION_HANDSHAKE
            | ((MpiIocInitReqWire::DWORDS as u32) << MPI_DOORBELL_ADD_DWORDS_SHIFT);
        self.mmio_write_u32(MPI_REG_DOORBELL, hs_cmd)?;
        for &word in &init_req.encode_dwords() {
            self.mmio_write_u32(MPI_REG_DOORBELL, word)?;
        }

        let mut ready = false;
        for _ in 0..MPTSAS_POLL_MAX_SPINS {
            if (self.mmio_read_u32(MPI_REG_HOST_INTERRUPT_STATUS)? & MPI_HIS_DOORBELL_INTERRUPT)
                != 0
            {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return Err(KernReturn::OperationTimedOut);
        }

        let mut reply_u16 = [0u16; 16];
        reply_u16[0] = (self.mmio_read_u32(MPI_REG_DOORBELL)? & MPI_DOORBELL_DATA_MASK) as u16;
        reply_u16[1] = (self.mmio_read_u32(MPI_REG_DOORBELL)? & MPI_DOORBELL_DATA_MASK) as u16;
        let total_u16 = ((reply_u16[1] & 0x00FF) as usize).clamp(5, 8) * 2;
        for item in reply_u16.iter_mut().take(total_u16).skip(2) {
            *item = (self.mmio_read_u32(MPI_REG_DOORBELL)? & MPI_DOORBELL_DATA_MASK) as u16;
        }

        self.mmio_write_u32(MPI_REG_HOST_INTERRUPT_STATUS, 0)?;
        self.mmio_write_u32(MPI_REG_HOST_INTERRUPT_STATUS, 0)?;

        if (reply_u16[7] & MPI_IOCSTATUS_MASK) != MPI_IOCSTATUS_SUCCESS {
            return Err(KernReturn::Failure);
        }
        let db = self.mmio_read_u32(MPI_REG_DOORBELL)?;
        if (db & MPI_IOC_STATE_MASK) != MPI_IOC_STATE_OPERATIONAL {
            return Err(KernReturn::Failure);
        }
        self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);
        Ok(db)
    }

    pub(super) fn seed_free_reply_fifo(&mut self) -> Result<(), KernReturn> {
        let reply_base = (self.page_bus_addrs[MPTSAS_DMA_REPLY_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        for slot in 0..MPTSAS_REPLY_POOL_SLOTS {
            let frame_addr = reply_base.wrapping_add((slot * MPTSAS_REPLY_FRAME_BYTES) as u32);
            self.mmio_write_u32(MPI_REG_REPLY_POST_FIFO, frame_addr)?;
        }
        Ok(())
    }

    pub(super) fn post_and_wait_reply(
        &mut self,
        req_addr_low: u32,
        expected_ctx: u32,
    ) -> Result<CompletedMpiReply, KernReturn> {
        self.mmio_write_u32(MPI_REG_REQUEST_POST_FIFO, req_addr_low)?;
        let mut raw_reply = MPI_REPLY_FIFO_EMPTY;
        for _ in 0..MPTSAS_POLL_MAX_SPINS {
            let v = self.mmio_read_u32(MPI_REG_REPLY_POST_FIFO)?;
            if v != MPI_REPLY_FIFO_EMPTY {
                raw_reply = v;
                break;
            }
            core::hint::spin_loop();
        }
        if raw_reply == MPI_REPLY_FIFO_EMPTY {
            return Err(KernReturn::OperationTimedOut);
        }

        fence(Ordering::SeqCst);
        if (raw_reply & MPI_ADDRESS_REPLY_A_BIT) == 0 {
            return Ok(CompletedMpiReply {
                ioc_status: MPI_IOCSTATUS_SUCCESS,
                scsi_status: SCSI_STATUS_GOOD,
                scsi_state: 0,
                msg_context: raw_reply & MPI_CONTEXT_REPLY_MASK,
            });
        }

        let reply_low = (raw_reply & MPI_CONTEXT_REPLY_MASK) << 1;
        let reply_base_low = (self.page_bus_addrs[MPTSAS_DMA_REPLY_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        let byte_off = reply_low
            .checked_sub(reply_base_low)
            .ok_or(KernReturn::Failure)? as usize;
        if byte_off + MpiScsiIoReplyWire::SIZE > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::Failure);
        }
        self.last_reply_slot = byte_off / MPTSAS_REPLY_FRAME_BYTES;

        let mut rep_buf = [0u8; MpiScsiIoReplyWire::SIZE];
        self.read_dma_page(MPTSAS_DMA_REPLY_PAGE_IDX, byte_off, &mut rep_buf)?;
        let decoded = MpiScsiIoReplyWire::decode(&rep_buf).ok_or(KernReturn::Failure)?;
        self.mmio_write_u32(MPI_REG_REPLY_POST_FIFO, reply_low)?;

        Ok(CompletedMpiReply {
            ioc_status: decoded.ioc_status & MPI_IOCSTATUS_MASK,
            scsi_status: decoded.scsi_status,
            scsi_state: decoded.scsi_state,
            msg_context: if decoded.msg_context == 0 {
                expected_ctx
            } else {
                decoded.msg_context
            },
        })
    }

}

impl Drop for MptsasHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u32(MPI_REG_HOST_INTERRUPT_MASK, MPI_HIM_POLL_MASK);
            let _ = self
                .bar1
                .write_u32(MPI_REG_DOORBELL, MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET);
        }
    }
}

#[path = "hw_ops_p64.rs"]
mod hw_ops_p64;

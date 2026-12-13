#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-mptsas` — Secondary PCIe `Bus 6` (`06:00.0` behind `00:1e.5` `pcie-root-port` `rp6`
//! `1b36:000c`) LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA / Darwin `AppleLSIFusionMPT`
//! (`mptsas1068` `1000:0054`, pure MMIO `BAR1` `16 KiB` MPI Doorbell / `REQUEST_POST_FIFO` /
//! `REPLY_POST_FIFO` + `BAR2` `64 KiB` Diag + `SGESimple64` Bus-Master DMA under Intel VT-d
//! Domain `39`, `IOVA = 0x5000_0000`, Stage M194 `v37.4.0`).

extern crate alloc;

pub mod consts;
pub mod sim;
pub use consts::*;
pub use sim::{
    seed_ram_backed_bar1_window, MptsasAperture, MptsasEngineCore, PassiveRamMptsasState,
    ShadowDmaPages, SimulatedMptsasBar1,
};

use crate::sim::{map_mptsas_bars, sanitize_sas_address, sync_passive_ram_read, sync_passive_ram_write};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY LSI Logic `SAS1068` Fusion-MPT (`1000:0054`).
pub static MPTSAS_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, MPTSAS_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> { res.map_err(|_| KernReturn::Failure) }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct CompletedMpiReply {
    ioc_status: u16,
    scsi_status: u8,
    scsi_state: u8,
    msg_context: u32,
}

struct MptsasHwState {
    bar1: MptsasAperture,
    _bar2_diag: Option<Revocable<IoMem>>,
    bar1_len_bytes: u64,
    bar2_diag_len_bytes: u64,
    _dma_pages: Vec<DmaCoherent<[u8; MPTSAS_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; MPTSAS_DMA_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    passive_ram: Option<PassiveRamMptsasState>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; MPTSAS_DMA_PAGES],
    req_slot: usize,
    cmd_seq: u32,
    last_reply_slot: usize,
    last_vtd_fsts: u32,
    snap: MptsasTelemetry,
}

impl MptsasHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= MPTSAS_DMA_PAGES || off.saturating_add(src.len()) > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() { kfail(ios[page].write_u8(off + i, b))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= MPTSAS_DMA_PAGES || off.saturating_add(dst.len()) > MPTSAS_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + i))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn clear_dma_range(&mut self, page: usize, off: usize, len: usize) -> Result<(), KernReturn> {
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

    fn mmio_write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        fence(Ordering::SeqCst);
        self.bar1.write_u32(off, val)?;
        if let (MptsasAperture::Simulated(ref mut sim), Some(ref mut shadow)) = (&mut self.bar1, &mut self.shadow_dma) {
            if off == MPI_REG_REQUEST_POST_FIFO {
                sim.service_pending_dma(shadow, &self.page_bus_addrs)?;
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            sync_passive_ram_write(&mut self.bar1, pram, shadow, &self.page_bus_addrs, off, val)?;
        }
        Ok(())
    }

    fn mmio_read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if let Some(ref mut pram) = self.passive_ram {
            sync_passive_ram_read(&mut self.bar1, pram, off)
        } else {
            self.bar1.read_u32(off)
        }
    }

    fn next_msg_context(&mut self, probe_tag: u64) -> u32 {
        self.cmd_seq = self.cmd_seq.wrapping_add(1).max(1);
        let tag_mix = ((probe_tag as u32) ^ ((probe_tag >> 32) as u32)) & 0x0000_FF00;
        let ctx = (MPTSAS_MSG_CONTEXT_MAGIC | (self.cmd_seq & 0x0000_00FF) | tag_mix) & MPI_CONTEXT_REPLY_MASK;
        if ctx == 0 { 1 } else { ctx }
    }

    fn alloc_req_slot(&mut self) -> (usize, u32) {
        let slot = self.req_slot;
        self.req_slot = (self.req_slot + 1) % MPTSAS_REQ_POOL_SLOTS;
        let req_iova = self.page_bus_addrs[MPTSAS_DMA_REQ_PAGE_IDX] + ((slot * MPTSAS_REQ_FRAME_BYTES) as u64);
        (slot, (req_iova & 0xFFFF_FFFF) as u32)
    }

    fn stage_req_slot(&mut self, slot: usize, encoded: &[u8]) -> Result<(), KernReturn> {
        if slot >= MPTSAS_REQ_POOL_SLOTS || encoded.len() > MPTSAS_REQ_FRAME_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut frame = [0u8; MPTSAS_REQ_FRAME_BYTES];
        frame[..encoded.len()].copy_from_slice(encoded);
        self.write_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, slot * MPTSAS_REQ_FRAME_BYTES, &frame)
    }

    /// Executes Fusion-MPT `IOC_INIT` (`0x02`) via `DOORBELL` (`+0x00`) Handshake (`0x420B_0000`),
    /// transitioning `DOORBELL` state from `READY (0x1000_0000)` to `OPERATIONAL (0x2000_0000)`.
    fn execute_handshake_ioc_init(&mut self) -> Result<u32, KernReturn> {
        let ctx = self.next_msg_context(0);
        let mut init_req = MpiIocInitReqWire::new_default(ctx);
        init_req.host_mfa_high_addr = (self.page_bus_addrs[MPTSAS_DMA_REQ_PAGE_IDX] >> 32) as u32;
        init_req.sense_buffer_high_addr = (self.page_bus_addrs[MPTSAS_DMA_SENSE_PAGE_IDX] >> 32) as u32;

        self.stage_req_slot(0, &init_req.encode())?;
        let hs_cmd = MPI_DOORBELL_FUNCTION_HANDSHAKE
            | ((MpiIocInitReqWire::DWORDS as u32) << MPI_DOORBELL_ADD_DWORDS_SHIFT);
        self.mmio_write_u32(MPI_REG_DOORBELL, hs_cmd)?;
        for &word in &init_req.encode_dwords() { self.mmio_write_u32(MPI_REG_DOORBELL, word)?; }

        let mut ready = false;
        for _ in 0..MPTSAS_POLL_MAX_SPINS {
            if (self.mmio_read_u32(MPI_REG_HOST_INTERRUPT_STATUS)? & MPI_HIS_DOORBELL_INTERRUPT) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready { return Err(KernReturn::OperationTimedOut); }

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

    fn seed_free_reply_fifo(&mut self) -> Result<(), KernReturn> {
        let reply_base = (self.page_bus_addrs[MPTSAS_DMA_REPLY_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        for slot in 0..MPTSAS_REPLY_POOL_SLOTS {
            let frame_addr = reply_base.wrapping_add((slot * MPTSAS_REPLY_FRAME_BYTES) as u32);
            self.mmio_write_u32(MPI_REG_REPLY_POST_FIFO, frame_addr)?;
        }
        Ok(())
    }

    fn post_and_wait_reply(&mut self, req_addr_low: u32, expected_ctx: u32) -> Result<CompletedMpiReply, KernReturn> {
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
        if raw_reply == MPI_REPLY_FIFO_EMPTY { return Err(KernReturn::OperationTimedOut); }

        fence(Ordering::SeqCst);
        if (raw_reply & MPI_ADDRESS_REPLY_A_BIT) == 0 {
            return Ok(CompletedMpiReply {
                ioc_status: MPI_IOCSTATUS_SUCCESS, scsi_status: SCSI_STATUS_GOOD, scsi_state: 0,
                msg_context: raw_reply & MPI_CONTEXT_REPLY_MASK,
            });
        }

        let reply_low = (raw_reply & MPI_CONTEXT_REPLY_MASK) << 1;
        let reply_base_low = (self.page_bus_addrs[MPTSAS_DMA_REPLY_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        let byte_off = reply_low.checked_sub(reply_base_low).ok_or(KernReturn::Failure)? as usize;
        if byte_off + MpiScsiIoReplyWire::SIZE > MPTSAS_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
        self.last_reply_slot = byte_off / MPTSAS_REPLY_FRAME_BYTES;

        let mut rep_buf = [0u8; MpiScsiIoReplyWire::SIZE];
        self.read_dma_page(MPTSAS_DMA_REPLY_PAGE_IDX, byte_off, &mut rep_buf)?;
        let decoded = MpiScsiIoReplyWire::decode(&rep_buf).ok_or(KernReturn::Failure)?;
        self.mmio_write_u32(MPI_REG_REPLY_POST_FIFO, reply_low)?;

        Ok(CompletedMpiReply {
            ioc_status: decoded.ioc_status & MPI_IOCSTATUS_MASK,
            scsi_status: decoded.scsi_status,
            scsi_state: decoded.scsi_state,
            msg_context: if decoded.msg_context == 0 { expected_ctx } else { decoded.msg_context },
        })
    }

    fn query_mfg_page5_sas_address(&mut self) -> Result<u64, KernReturn> {
        self.clear_dma_range(MPTSAS_DMA_DATA_PAGE_IDX, 0, 32)?;
        let ctx = self.next_msg_context(0);
        let cfg = MpiConfigReqWire::new_read_mfg_page5(ctx, self.page_bus_addrs[MPTSAS_DMA_DATA_PAGE_IDX]);
        let (slot, req_low) = self.alloc_req_slot();
        self.stage_req_slot(slot, &cfg.encode())?;
        let rep = self.post_and_wait_reply(req_low, ctx)?;
        self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);
        if rep.ioc_status != MPI_IOCSTATUS_SUCCESS { return Ok(MPTSAS_SAS_ADDRESS_DEFAULT); }
        let mut mfg5 = [0u8; 16];
        self.read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut mfg5)?;
        let raw_sas = u64::from_le_bytes([
            mfg5[4], mfg5[5], mfg5[6], mfg5[7], mfg5[8], mfg5[9], mfg5[10], mfg5[11],
        ]);
        Ok(sanitize_sas_address(raw_sas))
    }

    fn execute_port_enable(&mut self) -> Result<(), KernReturn> {
        let ctx = self.next_msg_context(0);
        let pe = MpiPortEnableReqWire::new(0, ctx);
        let (slot, req_low) = self.alloc_req_slot();
        self.stage_req_slot(slot, &pe.encode())?;
        let rep = self.post_and_wait_reply(req_low, ctx)?;
        self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);
        if rep.ioc_status != MPI_IOCSTATUS_SUCCESS { return Err(KernReturn::Failure); }
        Ok(())
    }

    fn execute_inquiry_dma(&mut self, target_id: u8, probe_tag: u64) -> Result<(u32, u64), KernReturn> {
        self.clear_dma_range(MPTSAS_DMA_DATA_PAGE_IDX, 0, 64)?;
        self.clear_dma_range(MPTSAS_DMA_SENSE_PAGE_IDX, 0, MPTSAS_SENSE_BUF_BYTES)?;
        let ctx = self.next_msg_context(probe_tag);
        let data_iova = self.page_bus_addrs[MPTSAS_DMA_DATA_PAGE_IDX];
        let sense_low = (self.page_bus_addrs[MPTSAS_DMA_SENSE_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        let req = MpiScsiIoReqWire::new_inquiry_36(target_id, ctx, data_iova, sense_low);
        let (slot, req_low) = self.alloc_req_slot();
        self.stage_req_slot(slot, &req.encode())?;
        let rep = self.post_and_wait_reply(req_low, ctx)?;
        self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);

        let ok = (rep.ioc_status == MPI_IOCSTATUS_SUCCESS || rep.ioc_status == MPI_IOCSTATUS_SCSI_DATA_UNDERRUN)
            && rep.scsi_status == SCSI_STATUS_GOOD
            && (rep.scsi_state & MPI_SCSI_STATE_NO_SCSI_STATUS) == 0;
        if !ok {
            let code = if rep.ioc_status != 0 { rep.ioc_status as u32 } else { rep.scsi_status as u32 };
            return Ok((code, 0));
        }
        let mut inq = [0u8; SCSI_INQUIRY_STD_LEN as usize];
        self.read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut inq)?;
        Ok((MPI_IOCSTATUS_SUCCESS as u32, extract_inquiry_product_u64_le(&inq).ok_or(KernReturn::Failure)?))
    }

    fn execute_read_capacity10_dma(&mut self, target_id: u8, probe_tag: u64) -> Result<(u32, u64, u32), KernReturn> {
        let data_iova = self.page_bus_addrs[MPTSAS_DMA_DATA_PAGE_IDX];
        let sense_low = (self.page_bus_addrs[MPTSAS_DMA_SENSE_PAGE_IDX] & 0xFFFF_FFFF) as u32;

        for _attempt in 0..2 {
            self.clear_dma_range(MPTSAS_DMA_DATA_PAGE_IDX, 0, 16)?;
            self.clear_dma_range(MPTSAS_DMA_SENSE_PAGE_IDX, 0, MPTSAS_SENSE_BUF_BYTES)?;
            let ctx = self.next_msg_context(probe_tag);
            let req = MpiScsiIoReqWire::new_read_capacity_10(target_id, ctx, data_iova, sense_low);
            let (slot, req_low) = self.alloc_req_slot();
            self.stage_req_slot(slot, &req.encode())?;
            let rep = self.post_and_wait_reply(req_low, ctx)?;
            self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);

            if rep.scsi_status == SCSI_STATUS_CHECK_CONDITION { continue; }
            if rep.ioc_status != MPI_IOCSTATUS_SUCCESS || rep.scsi_status != SCSI_STATUS_GOOD {
                let code = if rep.ioc_status != 0 { rep.ioc_status as u32 } else { rep.scsi_status as u32 };
                return Ok((code, 0, 0));
            }
            let mut raw_cap = [0u8; ScsiReadCapacity10DataWire::SIZE];
            self.read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut raw_cap)?;
            let cap = ScsiReadCapacity10DataWire::decode(&raw_cap).ok_or(KernReturn::Failure)?;
            let blocks = cap.total_blocks();
            if blocks == 0 { return Err(KernReturn::Failure); }
            return Ok((MPI_IOCSTATUS_SUCCESS as u32, blocks, cap.block_len));
        }
        Err(KernReturn::Failure)
    }

    fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
        for page in 0..MPTSAS_DMA_PAGES { self.clear_dma_range(page, 0, MPTSAS_DMA_PAGE_BYTES)?; }
        self.snap.mpi_cmds_completed = 0;

        self.mmio_write_u32(MPI_REG_DOORBELL, MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET)?;
        let ready_db = self.mmio_read_u32(MPI_REG_DOORBELL)?;
        if (ready_db & MPI_IOC_STATE_MASK) != MPI_IOC_STATE_READY
            && (ready_db & MPI_IOC_STATE_MASK) != MPI_IOC_STATE_OPERATIONAL
        {
            return Err(KernReturn::Failure);
        }
        self.mmio_write_u32(MPI_REG_HOST_INTERRUPT_MASK, MPI_HIM_POLL_MASK)?;

        let op_db = self.execute_handshake_ioc_init()?;
        self.seed_free_reply_fifo()?;
        let sas_address = self.query_mfg_page5_sas_address()?;
        self.execute_port_enable()?;

        let (inq_st, prod_u64) = self.execute_inquiry_dma(0, 0)?;
        let (target0_blocks, target0_blk_sz, last_st) = if inq_st == (MPI_IOCSTATUS_SUCCESS as u32) {
            let (cap_st, blocks, blk_sz) = self.execute_read_capacity10_dma(0, 0)?;
            (blocks, if blk_sz == 0 { MPTSAS_DEFAULT_BLOCK_SIZE } else { blk_sz }, cap_st)
        } else {
            (0, MPTSAS_DEFAULT_BLOCK_SIZE, inq_st)
        };

        let effective_bus = if pci_bus == 0 { MPTSAS_SECONDARY_BUS_DEFAULT } else { pci_bus };
        self.snap = MptsasTelemetry {
            online: true, vtd_domain_id: VTD_MPTSAS_DOMAIN_ID, pci_bus: effective_bus,
            port_count: MPTSAS_PORT_COUNT_DEFAULT, sas_address,
            bar1_len_bytes: self.bar1_len_bytes, bar2_diag_len_bytes: self.bar2_diag_len_bytes,
            target0_blocks, target0_block_size: target0_blk_sz, target0_product_u64: prod_u64,
            iova_base: MPTSAS_DMA_IOVA_BASE, doorbell_state: op_db & MPI_IOC_STATE_MASK,
            mpi_cmds_completed: self.snap.mpi_cmds_completed, last_ioc_status: last_st,
            last_probe_op: 0, last_probe_target: 0, last_probe_tag: 0,
        };
        Ok(())
    }
}

impl Drop for MptsasHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar1.write_u32(MPI_REG_HOST_INTERRUPT_MASK, MPI_HIM_POLL_MASK);
            let _ = self.bar1.write_u32(MPI_REG_DOORBELL, MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET);
        }
    }
}

/// Hardware controller for Secondary PCIe `Bus 6` (`06:00.0` behind `00:1e.5` `pcie-root-port` `rp6`)
/// LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA (`1000:0054`) isolated in Intel VT-d Domain `39`
/// (`IOVA = 0x5000_0000`) and published as Darwin `AppleLSIFusionMPTController`.
pub struct PciMptsasController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<MptsasTelemetry>,
    state: IrqSpinLock<MptsasHwState>,
}

pub type MptsasPciController = PciMptsasController;
pub type MptsasController = PciMptsasController;

impl PciMptsasController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; MPTSAS_DMA_PAGES] {
        [MPTSAS_REQ_POOL_IOVA, MPTSAS_REPLY_POOL_IOVA, MPTSAS_SENSE_BUF_IOVA, MPTSAS_DATA_BUF_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8, bar1: MptsasAperture, bar1_len_bytes: u64, bar2_diag_len_bytes: u64,
        passive_ram: Option<PassiveRamMptsasState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { MPTSAS_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; MPTSAS_DMA_PAGE_BYTES]; MPTSAS_DMA_PAGES]);
        let mut hw = MptsasHwState {
            bar1, _bar2_diag: None, bar1_len_bytes, bar2_diag_len_bytes,
            _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow), passive_ram,
            _vtd_domain: None, page_bus_addrs: Self::default_vtd_bus_addrs(),
            req_slot: 1, cmd_seq: 0, last_reply_slot: 0, last_vtd_fsts: 0, snap: MptsasTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: MPTSAS_BAR1_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciMptsasDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_mptsas(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != MPTSAS_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar1_mmio, bar1_len_bytes, bar2_diag, bar2_diag_len_bytes) = map_mptsas_bars(dev)?;

        let mut dma_pages = Vec::with_capacity(MPTSAS_DMA_PAGES);
        for _ in 0..MPTSAS_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; MPTSAS_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), MPTSAS_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), MPTSAS_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_MPTSAS_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = MPTSAS_DMA_IOVA_BASE + (idx as u64) * (MPTSAS_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough() && (0..MPTSAS_DMA_PAGES).all(|idx| {
            domain.translate_iova(MPTSAS_DMA_IOVA_BASE + (idx as u64) * (MPTSAS_DMA_PAGE_BYTES as u64)) == Some(dma_pages[idx].iova())
        });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = MptsasHwState {
            bar1: MptsasAperture::Mmio(bar1_mmio), _bar2_diag: bar2_diag,
            bar1_len_bytes, bar2_diag_len_bytes, _dma_pages: dma_pages, dma_ios: Some(dma_ios),
            shadow_dma: None, passive_ram: None, _vtd_domain: Some(domain), page_bus_addrs,
            req_slot: 1, cmd_seq: 0, last_reply_slot: 0, last_vtd_fsts: 0, snap: MptsasTelemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar1.write_u32(MPI_REG_DOORBELL, MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_mptsas(dev, vtd)
    }

    pub fn from_mmio_for_test(bar1: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar1.len() < MPTSAS_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let bar_len = bar1.len() as u64;
        if kfail(bar1.read_u32(MPI_REG_DOORBELL))? == 0 { seed_ram_backed_bar1_window(&bar1)?; }
        Self::from_test_aperture(
            MPTSAS_SECONDARY_BUS_DEFAULT, MptsasAperture::Mmio(Revocable::new(bar1)),
            bar_len, MPTSAS_BAR2_DIAG_BYTES as u64, Some(PassiveRamMptsasState::new()),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_config_for_test(
            pci_bus, MPTSAS_SAS_ADDRESS_DEFAULT, MPTSAS_DEFAULT_TARGET0_BLOCKS, 0x0001,
        )
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, sas_address: u64, target0_blocks: u64, attached_target_mask: u16,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedMptsasBar1::new(sas_address, target0_blocks, attached_target_mask);
        Self::from_test_aperture(
            pci_bus, MptsasAperture::Simulated(sim),
            MPTSAS_BAR1_MMIO_BYTES as u64, MPTSAS_BAR2_DIAG_BYTES as u64, None,
        )
    }

    #[inline] pub fn pci_device(&self) -> Option<&Arc<PciDevice>> { self.pci_dev.as_ref() }
    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.pci_bus() }
    #[inline] pub fn sas_address(&self) -> u64 { self.telemetry_seqlock.read().sas_address }
    #[inline] pub fn port_count(&self) -> u8 { self.telemetry_seqlock.read().port_count }
    #[inline] pub fn bar1_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar1_len_bytes }
    #[inline] pub fn bar2_diag_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar2_diag_len_bytes }
    #[inline] pub fn target0_blocks(&self) -> u64 { self.telemetry_seqlock.read().target0_blocks }
    #[inline] pub fn target0_block_size(&self) -> u32 { self.telemetry_seqlock.read().target0_block_size }
    #[inline] pub fn target0_product_u64(&self) -> u64 { self.telemetry_seqlock.read().target0_product_u64 }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn mpi_cmds_completed(&self) -> u32 { self.telemetry_seqlock.read().mpi_cmds_completed }
    #[inline] pub fn doorbell_state(&self) -> u32 { self.telemetry_seqlock.read().doorbell_state }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; MPTSAS_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> MptsasTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn read_pci_cfg_u32(&self, offset: usize) -> Result<u32, KernReturn> {
        kfail(self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?.read_cfg_u32(offset))
    }

    /// Returns `(pci_bus, sas_address, bar1_len_bytes, target0_blocks, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, u64, u64, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.sas_address, t.bar1_len_bytes, t.target0_blocks, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> {
        self.state.lock().mmio_read_u32(reg_offset)
    }

    pub fn read_staged_ioc_init_dma(&self) -> Result<MpiIocInitReqWire, KernReturn> {
        let mut raw = [0u8; MpiIocInitReqWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, 0, &mut raw)?;
        MpiIocInitReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_req_frame_dma(&self, slot: usize) -> Result<MpiScsiIoReqWire, KernReturn> {
        if slot >= MPTSAS_REQ_POOL_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; MpiScsiIoReqWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, slot * MPTSAS_REQ_FRAME_BYTES, &mut raw)?;
        MpiScsiIoReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_reply_frame_dma(&self, slot: usize) -> Result<MpiScsiIoReplyWire, KernReturn> {
        if slot >= MPTSAS_REPLY_POOL_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; MpiScsiIoReplyWire::SIZE];
        self.state.lock().read_dma_page(MPTSAS_DMA_REPLY_PAGE_IDX, slot * MPTSAS_REPLY_FRAME_BYTES, &mut raw)?;
        MpiScsiIoReplyWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_sense_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(MPTSAS_SENSE_BUF_BYTES);
        self.state.lock().read_dma_page(MPTSAS_DMA_SENSE_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    pub fn read_data_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let take = dst.len().min(MPTSAS_DMA_PAGE_BYTES);
        self.state.lock().read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut MptsasHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Submits a live Fusion-MPT `SGESimple64` Bus-Master DMA probe under Intel VT-d Domain `39`:
    /// - `op == 1` (`INQUIRY` 36B): returns `Ok((ioc_status, mpi_cmds_completed, product_ascii_u64))`.
    /// - `op == 2` (`READ CAPACITY(10)` 8B): returns `Ok((ioc_status, mpi_cmds_completed, total_blocks))`.
    pub fn submit_dma_probe(&self, op: u32, target_id: u32, probe_tag: u64) -> Result<(u32, u32, u64), KernReturn> {
        if (op != MPTSAS_PROBE_OP_INQUIRY && op != MPTSAS_PROBE_OP_READ_CAPACITY10) || target_id >= MPTSAS_MAX_TARGETS {
            return Err(KernReturn::InvalidArgument);
        }
        let mut st = self.state.lock();
        st.write_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, MPTSAS_PROBE_TAG_SCRATCH_OFFSET, &probe_tag.to_le_bytes())?;

        let (ioc_status, product_or_blocks) = match op {
            MPTSAS_PROBE_OP_INQUIRY => {
                let (status, prod_u64) = st.execute_inquiry_dma(target_id as u8, probe_tag)?;
                if status == (MPI_IOCSTATUS_SUCCESS as u32) && target_id == 0 {
                    st.snap.target0_product_u64 = prod_u64;
                }
                (status, prod_u64)
            }
            MPTSAS_PROBE_OP_READ_CAPACITY10 => {
                let (status, blocks, blk_sz) = st.execute_read_capacity10_dma(target_id as u8, probe_tag)?;
                if status == (MPI_IOCSTATUS_SUCCESS as u32) && target_id == 0 && blocks > 0 {
                    st.snap.target0_blocks = blocks;
                    if blk_sz > 0 { st.snap.target0_block_size = blk_sz; }
                }
                (status, blocks)
            }
            _ => return Err(KernReturn::InvalidArgument),
        };

        self.audit_vtd_clean(&mut st)?;
        let mut tag_echo = [0u8; 8];
        st.read_dma_page(MPTSAS_DMA_REQ_PAGE_IDX, MPTSAS_PROBE_TAG_SCRATCH_OFFSET, &mut tag_echo)?;
        st.snap.doorbell_state = st.mmio_read_u32(MPI_REG_DOORBELL)? & MPI_IOC_STATE_MASK;
        st.snap.last_ioc_status = ioc_status;
        st.snap.last_probe_op = op;
        st.snap.last_probe_target = target_id;
        st.snap.last_probe_tag = u64::from_le_bytes(tag_echo);
        let done = st.snap.mpi_cmds_completed;
        self.telemetry_seqlock.write(st.snap);
        Ok((ioc_status, done, product_or_blocks))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} ports={} sas_addr=0x{:016x} iova_base=0x{:x} bar1_bytes={} bar2_bytes={} target0_blocks={} block_size={} mpi_cmds={} last_status=0x{:x} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus,
            t.port_count, t.sas_address, t.iova_base, t.bar1_len_bytes, t.bar2_diag_len_bytes,
            t.target0_blocks, t.target0_block_size, t.mpi_cmds_completed, t.last_ioc_status,
            self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_mptsas(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<PciMptsasController>, KernReturn> {
    PciMptsasController::probe_and_init_mptsas(dev, vtd)
}

impl ServiceInstance for PciMptsasController {
    fn class_name(&self) -> &'static str { IOREG_MPTSAS_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_MPTSAS_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_MPTSAS_CLASS));
        out.insert("Transport", OsValue::string(IOREG_MPTSAS_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("SasPortCount", OsValue::u64(t.port_count as u64));
        out.insert("SASAddress", OsValue::u64(t.sas_address));
        out.insert("Bar1LenBytes", OsValue::u64(t.bar1_len_bytes));
        out.insert("Bar2DiagLenBytes", OsValue::u64(t.bar2_diag_len_bytes));
        out.insert("Target0Blocks", OsValue::u64(t.target0_blocks));
        out.insert("Target0BlockSize", OsValue::u64(t.target0_block_size as u64));
        out.insert("Target0ProductAsciiLE", OsValue::u64(t.target0_product_u64));
        out.insert("DoorbellState", OsValue::u64(t.doorbell_state as u64));
        out.insert("MpiCmdsCompleted", OsValue::u64(t.mpi_cmds_completed as u64));
        out.insert("LastIocStatus", OsValue::u64(t.last_ioc_status as u64));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding LSI Logic `SAS1068` Fusion-MPT (`1000:0054`)
/// and publishing `AppleLSIFusionMPTController` in `IoRegistry`.
pub struct PciMptsasDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciMptsasController>>>,
}

pub type MptsasPciDriver = PciMptsasDriver;

impl PciMptsasDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciMptsasController>> { self.bound_ctrl.lock().clone() }
}

impl Driver<PciBus> for PciMptsasDriver {
    fn driver_name(&self) -> &'static str { IOREG_MPTSAS_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_MPTSAS_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &MPTSAS_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciMptsasController::probe_and_init_mptsas(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}

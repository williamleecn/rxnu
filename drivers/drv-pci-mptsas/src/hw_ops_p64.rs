#![forbid(unsafe_code)]

//! LSI `SAS1068` Fusion-MPT Manufacturing Page 5, `PORT_ENABLE`, `INQUIRY`, `READ CAPACITY(10)`,
//! and `init_hardware` orchestration for `MptsasHwState`.

use rxnu_mach::KernReturn;

use super::MptsasHwState;
use crate::consts::*;
use crate::sim::sanitize_sas_address;

impl MptsasHwState {
    fn query_mfg_page5_sas_address(&mut self) -> Result<u64, KernReturn> {
        self.clear_dma_range(MPTSAS_DMA_DATA_PAGE_IDX, 0, 32)?;
        let ctx = self.next_msg_context(0);
        let cfg = MpiConfigReqWire::new_read_mfg_page5(
            ctx,
            self.page_bus_addrs[MPTSAS_DMA_DATA_PAGE_IDX],
        );
        let (slot, req_low) = self.alloc_req_slot();
        self.stage_req_slot(slot, &cfg.encode())?;
        let rep = self.post_and_wait_reply(req_low, ctx)?;
        self.snap.mpi_cmds_completed = self.snap.mpi_cmds_completed.saturating_add(1);
        if rep.ioc_status != MPI_IOCSTATUS_SUCCESS {
            return Ok(MPTSAS_SAS_ADDRESS_DEFAULT);
        }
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
        if rep.ioc_status != MPI_IOCSTATUS_SUCCESS {
            return Err(KernReturn::Failure);
        }
        Ok(())
    }

    pub(crate) fn execute_inquiry_dma(
        &mut self,
        target_id: u8,
        probe_tag: u64,
    ) -> Result<(u32, u64), KernReturn> {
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

        let ok = (rep.ioc_status == MPI_IOCSTATUS_SUCCESS
            || rep.ioc_status == MPI_IOCSTATUS_SCSI_DATA_UNDERRUN)
            && rep.scsi_status == SCSI_STATUS_GOOD
            && (rep.scsi_state & MPI_SCSI_STATE_NO_SCSI_STATUS) == 0;
        if !ok {
            let code = if rep.ioc_status != 0 {
                rep.ioc_status as u32
            } else {
                rep.scsi_status as u32
            };
            return Ok((code, 0));
        }
        let mut inq = [0u8; SCSI_INQUIRY_STD_LEN as usize];
        self.read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut inq)?;
        Ok((
            MPI_IOCSTATUS_SUCCESS as u32,
            extract_inquiry_product_u64_le(&inq).ok_or(KernReturn::Failure)?,
        ))
    }

    pub(crate) fn execute_read_capacity10_dma(
        &mut self,
        target_id: u8,
        probe_tag: u64,
    ) -> Result<(u32, u64, u32), KernReturn> {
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

            if rep.scsi_status == SCSI_STATUS_CHECK_CONDITION {
                continue;
            }
            if rep.ioc_status != MPI_IOCSTATUS_SUCCESS || rep.scsi_status != SCSI_STATUS_GOOD {
                let code = if rep.ioc_status != 0 {
                    rep.ioc_status as u32
                } else {
                    rep.scsi_status as u32
                };
                return Ok((code, 0, 0));
            }
            let mut raw_cap = [0u8; ScsiReadCapacity10DataWire::SIZE];
            self.read_dma_page(MPTSAS_DMA_DATA_PAGE_IDX, 0, &mut raw_cap)?;
            let cap = ScsiReadCapacity10DataWire::decode(&raw_cap).ok_or(KernReturn::Failure)?;
            let blocks = cap.total_blocks();
            if blocks == 0 {
                return Err(KernReturn::Failure);
            }
            return Ok((MPI_IOCSTATUS_SUCCESS as u32, blocks, cap.block_len));
        }
        Err(KernReturn::Failure)
    }

    pub(crate) fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
        for page in 0..MPTSAS_DMA_PAGES {
            self.clear_dma_range(page, 0, MPTSAS_DMA_PAGE_BYTES)?;
        }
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
        let (target0_blocks, target0_blk_sz, last_st) = if inq_st == (MPI_IOCSTATUS_SUCCESS as u32)
        {
            let (cap_st, blocks, blk_sz) = self.execute_read_capacity10_dma(0, 0)?;
            (
                blocks,
                if blk_sz == 0 {
                    MPTSAS_DEFAULT_BLOCK_SIZE
                } else {
                    blk_sz
                },
                cap_st,
            )
        } else {
            (0, MPTSAS_DEFAULT_BLOCK_SIZE, inq_st)
        };

        let effective_bus = if pci_bus == 0 {
            MPTSAS_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        self.snap = MptsasTelemetry {
            online: true,
            vtd_domain_id: VTD_MPTSAS_DOMAIN_ID,
            pci_bus: effective_bus,
            port_count: MPTSAS_PORT_COUNT_DEFAULT,
            sas_address,
            bar1_len_bytes: self.bar1_len_bytes,
            bar2_diag_len_bytes: self.bar2_diag_len_bytes,
            target0_blocks,
            target0_block_size: target0_blk_sz,
            target0_product_u64: prod_u64,
            iova_base: MPTSAS_DMA_IOVA_BASE,
            doorbell_state: op_db & MPI_IOC_STATE_MASK,
            mpi_cmds_completed: self.snap.mpi_cmds_completed,
            last_ioc_status: last_st,
            last_probe_op: 0,
            last_probe_target: 0,
            last_probe_tag: 0,
        };
        Ok(())
    }
}

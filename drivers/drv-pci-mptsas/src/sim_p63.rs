#![forbid(unsafe_code)]

//! Fusion-MPT pending MFA request queue processor, Manufacturing Page `5` responder,
//! and `SGESimple64` `INQUIRY` / `READ CAPACITY(10)` / `TEST UNIT READY` + SPC-3
//! `UNIT ATTENTION` SCSI engine on `MptsasEngineCore`.

use rxnu_mach::KernReturn;

use super::{MptsasEngineCore, ShadowDmaPages};
use crate::consts::*;

fn resolve_shadow_iova(
    page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    iova: u64,
    needed_bytes: usize,
) -> Option<(usize, usize)> {
    for (idx, &base) in page_bus_addrs.iter().enumerate() {
        if iova >= base && iova < base + (MPTSAS_DMA_PAGE_BYTES as u64) {
            let off = (iova - base) as usize;
            if off.saturating_add(needed_bytes) <= MPTSAS_DMA_PAGE_BYTES {
                return Some((idx, off));
            }
        }
    }
    None
}

fn write_shadow_bytes(
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    iova: u64,
    src: &[u8],
) -> Result<(), KernReturn> {
    if src.is_empty() {
        return Ok(());
    }
    let (pg, off) =
        resolve_shadow_iova(page_bus_addrs, iova, src.len()).ok_or(KernReturn::Failure)?;
    shadow_dma[pg][off..off + src.len()].copy_from_slice(src);
    Ok(())
}

impl MptsasEngineCore {
    fn post_address_reply(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
        reply_bytes: &[u8],
    ) -> Result<(), KernReturn> {
        let Some(free_low) = self.pop_reply_free() else {
            self.ioc_state = MPI_IOC_STATE_FAULT | 0x0006;
            return Ok(());
        };
        let reply_iova = self.host_mfa_high_addr | (free_low as u64);
        let cap = if self.reply_frame_size == 0 {
            reply_bytes.len()
        } else {
            reply_bytes.len().min(self.reply_frame_size as usize)
        };
        write_shadow_bytes(shadow_dma, page_bus_addrs, reply_iova, &reply_bytes[..cap])?;
        self.push_reply_post((free_low >> 1) | MPI_ADDRESS_REPLY_A_BIT);
        Ok(())
    }

    pub fn service_pending_requests(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        if self.pending_head == self.pending_tail {
            return Ok(());
        }
        if self.ioc_state != MPI_IOC_STATE_OPERATIONAL {
            if (self.ioc_state & MPI_IOC_STATE_FAULT) == 0 {
                self.ioc_state = MPI_IOC_STATE_FAULT | (MPI_IOCSTATUS_INVALID_STATE as u32);
            }
            self.pending_head = self.pending_tail;
            return Ok(());
        }

        while self.pending_head != self.pending_tail {
            let req_low = self.pending_reqs[self.pending_head];
            self.pending_head = (self.pending_head + 1) % MPTSAS_FIFO_DEPTH;
            let req_iova = self.host_mfa_high_addr | (req_low as u64);
            let (pg, off) =
                resolve_shadow_iova(page_bus_addrs, req_iova, 64).ok_or(KernReturn::Failure)?;
            let mut frame = [0u8; 64];
            frame.copy_from_slice(&shadow_dma[pg][off..off + 64]);

            match frame[3] {
                MPI_FUNCTION_IOC_INIT => {
                    let init = MpiIocInitReqWire::decode(&frame).ok_or(KernReturn::Failure)?;
                    let rep = self.apply_ioc_init(&init);
                    self.post_address_reply(shadow_dma, page_bus_addrs, &rep)?;
                }
                MPI_FUNCTION_PORT_ENABLE => {
                    let pe = MpiPortEnableReqWire::decode(&frame).ok_or(KernReturn::Failure)?;
                    let mut rep = [0u8; 20];
                    rep[2] = 5;
                    rep[3] = pe.function;
                    rep[6] = pe.port_number;
                    rep[8..12].copy_from_slice(&pe.msg_context.to_le_bytes());
                    self.post_address_reply(shadow_dma, page_bus_addrs, &rep)?;
                }
                MPI_FUNCTION_CONFIG => {
                    let cfg = MpiConfigReqWire::decode(&frame).ok_or(KernReturn::Failure)?;
                    let mut ioc_st = MPI_IOCSTATUS_CONFIG_INVALID_PAGE;
                    if cfg.page_type == MPI_CONFIG_PAGETYPE_MANUFACTURING
                        && cfg.page_number == MPI_MANUFACTURING5_PAGE_NUMBER
                    {
                        ioc_st = MPI_IOCSTATUS_SUCCESS;
                        if cfg.action == MPI_CONFIG_ACTION_PAGE_READ_CURRENT
                            && cfg.page_buffer_sge.byte_length() >= 12
                        {
                            let mut mfg5 = [0u8; 24];
                            mfg5[0..4].copy_from_slice(&[
                                MPI_MANUFACTURING5_PAGE_VERSION,
                                MPI_MANUFACTURING5_PAGE_DWORDS,
                                MPI_MANUFACTURING5_PAGE_NUMBER,
                                MPI_CONFIG_PAGETYPE_MANUFACTURING,
                            ]);
                            mfg5[4..12].copy_from_slice(&self.sas_address.to_le_bytes());
                            let take = (cfg.page_buffer_sge.byte_length() as usize).min(mfg5.len());
                            let dst = if cfg.page_buffer_sge.is_64bit() {
                                cfg.page_buffer_sge.address
                            } else {
                                cfg.page_buffer_sge.address & 0xFFFF_FFFF
                            };
                            write_shadow_bytes(shadow_dma, page_bus_addrs, dst, &mfg5[..take])?;
                        }
                    }
                    let mut rep = [0u8; 24];
                    rep[0] = cfg.action;
                    rep[2] = 6;
                    rep[3] = MPI_FUNCTION_CONFIG;
                    rep[8..12].copy_from_slice(&cfg.msg_context.to_le_bytes());
                    rep[14..16].copy_from_slice(&ioc_st.to_le_bytes());
                    rep[20..24].copy_from_slice(&[
                        MPI_MANUFACTURING5_PAGE_VERSION,
                        MPI_MANUFACTURING5_PAGE_DWORDS,
                        cfg.page_number,
                        cfg.page_type,
                    ]);
                    self.post_address_reply(shadow_dma, page_bus_addrs, &rep)?;
                }
                MPI_FUNCTION_SCSI_IO_REQUEST => {
                    let req = MpiScsiIoReqWire::decode(&frame).ok_or(KernReturn::Failure)?;
                    self.process_scsi_io(&req, shadow_dma, page_bus_addrs)?;
                }
                _ => {
                    self.ioc_state =
                        MPI_IOC_STATE_FAULT | (MPI_IOCSTATUS_INVALID_FUNCTION as u32);
                }
            }
        }
        Ok(())
    }

    fn process_scsi_io(
        &mut self,
        req: &MpiScsiIoReqWire,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; MPTSAS_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        let mut err_rep = MpiScsiIoReplyWire {
            target_id: req.target_id,
            bus: req.bus,
            msg_length: 9,
            function: req.function,
            cdb_length: req.cdb_length,
            sense_buffer_length: req.sense_buffer_length,
            msg_flags: req.msg_flags,
            msg_context: req.msg_context,
            scsi_status: SCSI_STATUS_GOOD,
            scsi_state: MPI_SCSI_STATE_NO_SCSI_STATUS,
            ioc_status: MPI_IOCSTATUS_SUCCESS,
            ..MpiScsiIoReplyWire::default()
        };
        if req.bus != 0 {
            err_rep.ioc_status = MPI_IOCSTATUS_SCSI_INVALID_BUS;
            return self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode());
        }
        if (req.target_id as u16) >= self.max_devices {
            err_rep.ioc_status = MPI_IOCSTATUS_SCSI_INVALID_TARGETID;
            return self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode());
        }
        let bit = if req.target_id < 16 {
            1u16 << (req.target_id as u32)
        } else {
            0
        };
        if (self.attached_target_mask & bit) == 0 || req.lun[1] != 0 {
            err_rep.ioc_status = MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE;
            return self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode());
        }
        if (req.sgl.flags() & MPI_SGE_FLAGS_ELEMENT_TYPE_MASK) != MPI_SGE_FLAGS_SIMPLE_ELEMENT {
            err_rep.ioc_status = MPI_IOCSTATUS_INVALID_SGL;
            return self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode());
        }

        let dst_iova = if req.sgl.is_64bit() {
            req.sgl.address
        } else {
            req.sgl.address & 0xFFFF_FFFF
        };
        let sge_cap = (req.sgl.byte_length() as usize).min(req.data_length as usize);

        if req.cdb[0] != SCSI_OP_INQUIRY
            && req.cdb[0] != SCSI_OP_REQUEST_SENSE
            && (self.unit_attention_mask & bit) != 0
        {
            self.unit_attention_mask &= !bit;
            let mut sense = [0u8; 18];
            sense[0] = 0x70;
            sense[2] = 0x06;
            sense[7] = 0x0A;
            sense[12] = 0x29;
            let sense_len = (req.sense_buffer_length as usize).min(sense.len());
            if sense_len > 0 && req.sense_buffer_low_addr != 0 {
                let sense_iova = self.sense_buf_high_addr | (req.sense_buffer_low_addr as u64);
                write_shadow_bytes(shadow_dma, page_bus_addrs, sense_iova, &sense[..sense_len])?;
            }
            err_rep.scsi_status = SCSI_STATUS_CHECK_CONDITION;
            err_rep.scsi_state = MPI_SCSI_STATE_AUTOSENSE_VALID;
            err_rep.ioc_status = MPI_IOCSTATUS_SCSI_DATA_UNDERRUN;
            err_rep.sense_count = sense_len as u32;
            return self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode());
        }

        match req.cdb[0] {
            SCSI_OP_INQUIRY => {
                let inq = build_mptsas_inquiry_36(
                    &MPTSAS_DEFAULT_VENDOR_8B,
                    &MPTSAS_DEFAULT_PRODUCT_16B,
                    &MPTSAS_DEFAULT_REVISION_4B,
                );
                let alloc = ((req.cdb[3] as usize) << 8) | (req.cdb[4] as usize);
                let xfer = sge_cap
                    .min(inq.len())
                    .min(if alloc == 0 { inq.len() } else { alloc });
                write_shadow_bytes(shadow_dma, page_bus_addrs, dst_iova, &inq[..xfer])?;
                if xfer == (req.data_length as usize) {
                    self.push_reply_post(req.msg_context & MPI_CONTEXT_REPLY_MASK);
                } else {
                    err_rep.scsi_state = 0;
                    err_rep.ioc_status = MPI_IOCSTATUS_SCSI_DATA_UNDERRUN;
                    err_rep.transfer_count = xfer as u32;
                    self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode())?;
                }
            }
            SCSI_OP_READ_CAPACITY_10 => {
                let cap = ScsiReadCapacity10DataWire::from_total_blocks(
                    self.target0_blocks,
                    MPTSAS_DEFAULT_BLOCK_SIZE,
                )
                .encode();
                write_shadow_bytes(
                    shadow_dma,
                    page_bus_addrs,
                    dst_iova,
                    &cap[..sge_cap.min(cap.len())],
                )?;
                self.push_reply_post(req.msg_context & MPI_CONTEXT_REPLY_MASK);
            }
            SCSI_OP_TEST_UNIT_READY => {
                self.push_reply_post(req.msg_context & MPI_CONTEXT_REPLY_MASK);
            }
            _ => {
                err_rep.scsi_status = SCSI_STATUS_CHECK_CONDITION;
                err_rep.scsi_state = MPI_SCSI_STATE_AUTOSENSE_VALID;
                err_rep.ioc_status = MPI_IOCSTATUS_SCSI_DATA_UNDERRUN;
                self.post_address_reply(shadow_dma, page_bus_addrs, &err_rep.encode())?;
            }
        }
        Ok(())
    }
}

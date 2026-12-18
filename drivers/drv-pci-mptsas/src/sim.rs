#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — PCI `BAR1` (`16 KiB` Fusion-MPT System Interface MMIO) &
//! `BAR2` (`64 KiB` Diagnostic MMIO) Mapper, Heap-Allocated `16 KiB` (`Box<[u8; 0x4000]>`) QEMU
//! 7.2.22 `hw/scsi/mptsas.c` (`mptsas1068` `1000:0054`) Device Model (`DOORBELL` Handshake +
//! `REQUEST_POST_FIFO` + `REPLY_POST_FIFO` + Manufacturing Page `5` + `SGESimple64` `INQUIRY` /
//! `READ CAPACITY(10)` + SPC-3 `UNIT ATTENTION`), and `4096`-Byte Host `IoMem` Companion State.

use crate::consts::*;
use rxnu_mach::KernReturn;

#[path = "sim_ext.rs"]
mod sim_ext;
pub use sim_ext::*;

pub type ShadowDmaPages = [[u8; MPTSAS_DMA_PAGE_BYTES]; MPTSAS_DMA_PAGES];

#[inline]
pub(super) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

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
    let (pg, off) = resolve_shadow_iova(page_bus_addrs, iova, src.len()).ok_or(KernReturn::Failure)?;
    shadow_dma[pg][off..off + src.len()].copy_from_slice(src);
    Ok(())
}

/// Core Fusion-MPT message engine shared by `SimulatedMptsasBar1` and `PassiveRamMptsasState`.
pub struct MptsasEngineCore {
    pub sas_address: u64,
    pub target0_blocks: u64,
    pub attached_target_mask: u16,
    pub unit_attention_mask: u16,
    pub ioc_state: u32,
    pub who_init: u8,
    pub max_devices: u16,
    pub max_buses: u8,
    pub reply_frame_size: u16,
    pub host_mfa_high_addr: u64,
    pub sense_buf_high_addr: u64,
    pub intr_status: u32,
    pub intr_mask: u32,
    pub host_diag: u32,
    pub diag_write_seq_step: u8,
    pub doorbell_mode: u8,
    pub doorbell_idx: usize,
    pub doorbell_cnt: usize,
    pub doorbell_msg: [u32; 16],
    pub doorbell_reply_u16: [u16; 16],
    pub doorbell_reply_idx: usize,
    pub doorbell_reply_len: usize,
    pub reply_free_q: [u32; MPTSAS_FIFO_DEPTH],
    pub reply_free_head: usize,
    pub reply_free_tail: usize,
    pub reply_post_q: [u32; MPTSAS_FIFO_DEPTH],
    pub reply_post_head: usize,
    pub reply_post_tail: usize,
    pub pending_reqs: [u32; MPTSAS_FIFO_DEPTH],
    pub pending_head: usize,
    pub pending_tail: usize,
}

impl MptsasEngineCore {
    pub fn new(sas_address: u64, target0_blocks: u64, attached_target_mask: u16) -> Self {
        let blocks = if target0_blocks == 0 {
            MPTSAS_DEFAULT_TARGET0_BLOCKS
        } else {
            target0_blocks
        };
        let mut core = Self {
            sas_address: sanitize_sas_address(sas_address),
            target0_blocks: blocks,
            attached_target_mask,
            unit_attention_mask: attached_target_mask,
            ioc_state: MPI_IOC_STATE_READY,
            who_init: 0,
            max_devices: MPTSAS_PORT_COUNT_DEFAULT as u16,
            max_buses: 1,
            reply_frame_size: 0,
            host_mfa_high_addr: 0,
            sense_buf_high_addr: 0,
            intr_status: 0,
            intr_mask: MPI_HIM_POLL_MASK,
            host_diag: 0,
            diag_write_seq_step: 0,
            doorbell_mode: 0,
            doorbell_idx: 0,
            doorbell_cnt: 0,
            doorbell_msg: [0u32; 16],
            doorbell_reply_u16: [0u16; 16],
            doorbell_reply_idx: 0,
            doorbell_reply_len: 0,
            reply_free_q: [0u32; MPTSAS_FIFO_DEPTH],
            reply_free_head: 0,
            reply_free_tail: 0,
            reply_post_q: [0u32; MPTSAS_FIFO_DEPTH],
            reply_post_head: 0,
            reply_post_tail: 0,
            pending_reqs: [0u32; MPTSAS_FIFO_DEPTH],
            pending_head: 0,
            pending_tail: 0,
        };
        core.reset_unit();
        core
    }

    pub fn reset_unit(&mut self) {
        self.ioc_state = MPI_IOC_STATE_READY;
        self.who_init = 0;
        self.max_devices = MPTSAS_PORT_COUNT_DEFAULT as u16;
        self.reply_frame_size = 0;
        self.host_mfa_high_addr = 0;
        self.sense_buf_high_addr = 0;
        self.intr_status = 0;
        self.intr_mask = MPI_HIM_POLL_MASK;
        self.doorbell_mode = 0;
        self.doorbell_idx = 0;
        self.doorbell_cnt = 0;
        self.doorbell_reply_idx = 0;
        self.doorbell_reply_len = 0;
        self.reply_free_head = 0;
        self.reply_free_tail = 0;
        self.reply_post_head = 0;
        self.reply_post_tail = 0;
        self.pending_head = 0;
        self.pending_tail = 0;
        self.unit_attention_mask = self.attached_target_mask;
    }

    #[inline]
    pub fn doorbell_read_word(&mut self) -> u32 {
        let mut ret =
            (((self.who_init as u32) << MPI_DOORBELL_WHO_INIT_SHIFT) & 0x0700_0000) | self.ioc_state;
        if self.doorbell_mode == 1 {
            ret |= MPI_DOORBELL_USED;
        } else if self.doorbell_mode == 2 {
            ret = (ret & !MPI_DOORBELL_DATA_MASK) | MPI_DOORBELL_USED;
            if self.doorbell_reply_idx < self.doorbell_reply_len {
                ret |= self.doorbell_reply_u16[self.doorbell_reply_idx] as u32;
                self.doorbell_reply_idx += 1;
            }
        }
        ret
    }

    pub fn push_reply_free(&mut self, reply_addr_low: u32) {
        let next = (self.reply_free_tail + 1) % MPTSAS_FIFO_DEPTH;
        if next == self.reply_free_head {
            self.ioc_state = MPI_IOC_STATE_FAULT | 0x0006;
        } else {
            self.reply_free_q[self.reply_free_tail] = reply_addr_low;
            self.reply_free_tail = next;
        }
    }

    fn pop_reply_free(&mut self) -> Option<u32> {
        if self.reply_free_head == self.reply_free_tail {
            return None;
        }
        let addr = self.reply_free_q[self.reply_free_head];
        self.reply_free_head = (self.reply_free_head + 1) % MPTSAS_FIFO_DEPTH;
        Some(addr)
    }

    fn push_reply_post(&mut self, reply_desc: u32) {
        let next = (self.reply_post_tail + 1) % MPTSAS_FIFO_DEPTH;
        if next == self.reply_post_head {
            self.ioc_state = MPI_IOC_STATE_FAULT | 0x0006;
        } else {
            self.reply_post_q[self.reply_post_tail] = reply_desc;
            self.reply_post_tail = next;
            self.intr_status |= MPI_HIS_REPLY_MESSAGE_INTERRUPT;
        }
    }

    pub fn pop_reply_post(&mut self) -> u32 {
        if self.reply_post_head == self.reply_post_tail {
            self.intr_status &= !MPI_HIS_REPLY_MESSAGE_INTERRUPT;
            return MPI_REPLY_FIFO_EMPTY;
        }
        let val = self.reply_post_q[self.reply_post_head];
        self.reply_post_head = (self.reply_post_head + 1) % MPTSAS_FIFO_DEPTH;
        val
    }

    fn apply_ioc_init(&mut self, init: &MpiIocInitReqWire) -> [u8; 20] {
        self.who_init = init.who_init;
        self.reply_frame_size = init.reply_frame_size;
        self.max_buses = init.max_buses;
        self.max_devices = if init.max_devices == 0 { 256 } else { init.max_devices as u16 };
        self.host_mfa_high_addr = (init.host_mfa_high_addr as u64) << 32;
        self.sense_buf_high_addr = (init.sense_buffer_high_addr as u64) << 32;
        if self.ioc_state == MPI_IOC_STATE_READY {
            self.ioc_state = MPI_IOC_STATE_OPERATIONAL;
        }
        let mut rep = [0u8; 20];
        rep[0] = init.who_init;
        rep[2] = 5;
        rep[3] = init.function;
        rep[5] = init.max_devices;
        rep[6] = init.max_buses;
        rep[8..12].copy_from_slice(&init.msg_context.to_le_bytes());
        rep
    }

    pub fn handle_doorbell_write(&mut self, val: u32) {
        if self.doorbell_mode == 1 {
            if self.doorbell_idx < self.doorbell_cnt && self.doorbell_idx < self.doorbell_msg.len() {
                self.doorbell_msg[self.doorbell_idx] = val;
                self.doorbell_idx += 1;
                if self.doorbell_idx == self.doorbell_cnt {
                    let mut raw = [0u8; 64];
                    for (i, &w) in self.doorbell_msg.iter().enumerate() {
                        raw[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                    }
                    if raw[3] == MPI_FUNCTION_IOC_INIT {
                        if let Some(init) = MpiIocInitReqWire::decode(&raw) {
                            let rep = self.apply_ioc_init(&init);
                            for i in 0..10 {
                                self.doorbell_reply_u16[i] =
                                    u16::from_le_bytes([rep[i * 2], rep[i * 2 + 1]]);
                            }
                            self.doorbell_reply_idx = 0;
                            self.doorbell_reply_len = 10;
                            self.doorbell_mode = 2;
                            self.intr_status |= MPI_HIS_DOORBELL_INTERRUPT;
                        }
                    } else {
                        self.doorbell_mode = 0;
                    }
                }
            }
            return;
        }
        match (val >> MPI_DOORBELL_FUNCTION_SHIFT) as u8 {
            MPI_FUNCTION_IOC_MESSAGE_UNIT_RESET => self.reset_unit(),
            MPI_FUNCTION_HANDSHAKE => {
                self.doorbell_mode = 1;
                self.doorbell_idx = 0;
                self.doorbell_cnt =
                    (((val >> MPI_DOORBELL_ADD_DWORDS_SHIFT) & 0xFF) as usize).min(16);
                self.intr_status |= MPI_HIS_DOORBELL_INTERRUPT;
            }
            _ => {}
        }
    }

    pub fn handle_his_write(&mut self) {
        if self.doorbell_mode == 2 {
            if self.doorbell_reply_idx >= self.doorbell_reply_len {
                self.doorbell_mode = 0;
            }
        } else {
            self.intr_status &= !MPI_HIS_DOORBELL_INTERRUPT;
        }
    }

    pub fn handle_write_sequence(&mut self, val: u32) {
        if (self.host_diag & MPI_DIAG_RW_ENABLE) != 0 {
            self.host_diag &= !MPI_DIAG_RW_ENABLE;
            self.diag_write_seq_step = 0;
            return;
        }
        let idx = self.diag_write_seq_step as usize;
        if idx < MPI_WRSEQ_KEY_SEQUENCE.len()
            && ((val & 0x0F) as u8) == MPI_WRSEQ_KEY_SEQUENCE[idx]
        {
            self.diag_write_seq_step += 1;
            if (self.diag_write_seq_step as usize) == MPI_WRSEQ_KEY_SEQUENCE.len() {
                self.host_diag |= MPI_DIAG_RW_ENABLE;
            }
        } else {
            self.diag_write_seq_step = 0;
        }
    }

    pub fn enqueue_request_post(&mut self, req_addr_low: u32) {
        let next = (self.pending_tail + 1) % MPTSAS_FIFO_DEPTH;
        if next == self.pending_head {
            self.ioc_state = MPI_IOC_STATE_FAULT | 0x0006;
        } else {
            self.pending_reqs[self.pending_tail] = req_addr_low & !0x03u32;
            self.pending_tail = next;
        }
    }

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
                _ => self.ioc_state = MPI_IOC_STATE_FAULT | (MPI_IOCSTATUS_INVALID_FUNCTION as u32),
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
        let bit = if req.target_id < 16 { 1u16 << (req.target_id as u32) } else { 0 };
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
                write_shadow_bytes(shadow_dma, page_bus_addrs, dst_iova, &cap[..sge_cap.min(cap.len())])?;
                self.push_reply_post(req.msg_context & MPI_CONTEXT_REPLY_MASK);
            }
            SCSI_OP_TEST_UNIT_READY => self.push_reply_post(req.msg_context & MPI_CONTEXT_REPLY_MASK),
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

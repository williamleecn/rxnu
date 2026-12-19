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

#[path = "sim_p63.rs"]
mod sim_p63;

pub type ShadowDmaPages = [[u8; MPTSAS_DMA_PAGE_BYTES]; MPTSAS_DMA_PAGES];

#[inline]
pub(super) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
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
        self.max_devices = if init.max_devices == 0 {
            256
        } else {
            init.max_devices as u16
        };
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
            if self.doorbell_idx < self.doorbell_cnt && self.doorbell_idx < self.doorbell_msg.len()
            {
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
}

#![forbid(unsafe_code)]

//! Intel `RCS0` / `BCS0` engine IDs, MI & `PIPE_CONTROL` ring command builder,
//! minimal LRC Page 1 register state builder, and Execlist context descriptor encoder.

use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::mm::PAGE_SIZE;

use crate::consts::*;
use crate::mmio::ForcewakeDomain;

/// Experimental Intel command streamer engines (`RCS0` Render & `BCS0` Blitter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelEngineId {
    Rcs0,
    Bcs0,
}

impl IntelEngineId {
    #[inline]
    pub const fn mmio_base(self) -> usize {
        match self {
            Self::Rcs0 => RCS0_MMIO_BASE,
            Self::Bcs0 => BCS0_MMIO_BASE,
        }
    }

    #[inline]
    pub const fn forcewake_domain(self, gen: IntelGpuGen) -> ForcewakeDomain {
        match self {
            Self::Rcs0 => ForcewakeDomain::Render,
            Self::Bcs0 => {
                if gen.is_gen12() {
                    ForcewakeDomain::GlobalBlitter
                } else {
                    ForcewakeDomain::Blitter
                }
            }
        }
    }
}

/// Pure MI & `PIPE_CONTROL` 32-bit dword command stream builder for Intel ring/batch buffers.
#[derive(Debug, Clone, Default)]
pub struct RingCommandBuilder {
    dwords: Vec<u32>,
}

impl RingCommandBuilder {
    pub fn new() -> Self {
        Self { dwords: Vec::new() }
    }

    #[inline]
    pub fn dwords(&self) -> &[u32] {
        &self.dwords
    }

    #[inline]
    pub fn into_dwords(self) -> Vec<u32> {
        self.dwords
    }

    #[inline]
    pub fn len_dwords(&self) -> usize {
        self.dwords.len()
    }

    #[inline]
    pub fn len_bytes(&self) -> usize {
        self.dwords.len() * 4
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.dwords.is_empty()
    }

    /// Emits `MI_NOOP` (`0x0000_0000`).
    pub fn emit_noop(&mut self) {
        self.dwords.push(MI_NOOP);
    }

    /// Emits `MI_LOAD_REGISTER_IMM` (`0x1100_0001`, `reg`, `val`).
    pub fn emit_mi_load_register_imm(&mut self, reg: u32, val: u32) {
        self.dwords.push(MI_LOAD_REGISTER_IMM_1);
        self.dwords.push(reg);
        self.dwords.push(val);
    }

    /// Emits 64-bit `MI_STORE_DATA_IMM` (`0x1040_0003`, `lo`, `hi`, `val_lo`, `val_hi`).
    pub fn emit_mi_store_data_imm(&mut self, ggtt_addr: u64, val64: u64) {
        self.dwords.push(MI_STORE_DATA_IMM_QWORD);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(val64 as u32);
        self.dwords.push((val64 >> 32) as u32);
    }

    /// Emits 64-bit `MI_FLUSH_DW` (`0x1300_4003`, `lo`, `hi`, `val_lo`, `val_hi`).
    pub fn emit_mi_flush_dw(&mut self, ggtt_addr: u64, val64: u64) {
        self.dwords.push(MI_FLUSH_DW_QWORD);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(val64 as u32);
        self.dwords.push((val64 >> 32) as u32);
    }

    /// Emits `MI_BATCH_BUFFER_START` (`0x1880_0001`, `lo`, `hi`).
    pub fn emit_mi_batch_buffer_start(&mut self, ggtt_addr: u64) {
        self.dwords.push(MI_BATCH_BUFFER_START_GGTT);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
    }

    /// Emits a 6-dword `PIPE_CONTROL` (`0x7A00_0004`) post-sync immediate fence write.
    /// Automatically appends Gen12/ADL-P `HDC_PIPELINE_FLUSH (0x200)` & `DEPTH_STALL (0x2000)`.
    pub fn emit_pipe_control(&mut self, gen: IntelGpuGen, ggtt_addr: u64, fence_val: u64) {
        let mut flags = PIPE_CONTROL_CS_STALL
            | PIPE_CONTROL_RENDER_TARGET_CACHE_FLUSH
            | PIPE_CONTROL_DC_FLUSH_ENABLE
            | PIPE_CONTROL_POST_SYNC_WRITE_IMM
            | PIPE_CONTROL_GLOBAL_GTT_IVB;
        if gen.is_gen12() {
            flags |= PIPE_CONTROL_HDC_PIPELINE_FLUSH | PIPE_CONTROL_DEPTH_STALL;
        }
        self.dwords.push(GFX_OP_PIPE_CONTROL_6DW);
        self.dwords.push(flags);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(fence_val as u32);
        self.dwords.push((fence_val >> 32) as u32);
    }

    /// Emits `MI_BATCH_BUFFER_END` (`0x0500_0000`).
    pub fn emit_batch_buffer_end(&mut self) {
        self.dwords.push(MI_BATCH_BUFFER_END);
    }

    /// Pads the command stream with `MI_NOOP` to an 8-byte (QWord) boundary required by ring tails.
    pub fn pad_to_qword(&mut self) {
        if (self.dwords.len() & 1) != 0 {
            self.emit_noop();
        }
    }
}

/// Builds a minimal 4 KiB (1024-dword) Logical Ring Context (LRC) Page 1 register state image.
pub fn build_lrc_register_context_page(
    engine_base: usize,
    ring_start_ggtt: u64,
    ring_tail: u32,
    ring_len_bytes: u32,
) -> Vec<u32> {
    let mut page = vec![0u32; LRC_PAGE_DWORDS];
    let base = engine_base as u32;
    let ring_ctl = (ring_len_bytes.saturating_sub(PAGE_SIZE as u32) & 0x001F_F000) | RING_CTL_ENABLE;

    // Header MI_NOOP followed by 7-pair MI_LOAD_REGISTER_IMM (`length = 2*7 - 1 = 13`).
    let pairs: [(u32, u32); 7] = [
        (base + RING_CTX_CTRL_OFF as u32, RING_CTX_CTRL_INIT),
        (base + RING_HEAD_OFF as u32, 0),
        (base + RING_TAIL_OFF as u32, ring_tail & !0x7),
        (base + RING_START_OFF as u32, ring_start_ggtt as u32),
        (base + RING_CTL_OFF as u32, ring_ctl),
        (base + RING_PDP0_UDW_OFF as u32, 0),
        (base + RING_PDP0_LDW_OFF as u32, 0),
    ];

    page[0] = MI_NOOP;
    page[1] = MI_LOAD_REGISTER_IMM_BASE | ((pairs.len() as u32) * 2 - 1);
    let mut idx = 2usize;
    for (reg, val) in pairs {
        page[idx] = reg;
        page[idx + 1] = val;
        idx += 2;
    }
    page[idx] = MI_BATCH_BUFFER_END;
    page
}

/// Encodes a 64-bit Execlist Context Descriptor (`context_lrca_ggtt | flags | (ctx_id << 32)`).
#[inline]
pub const fn encode_execlist_descriptor(
    gen: IntelGpuGen,
    context_lrca_ggtt: u64,
    ctx_id: u32,
) -> u64 {
    let flags = if gen.is_gen12() {
        EXECLIST_DESC_VALID | EXECLIST_DESC_GEN12_64B | EXECLIST_DESC_PRIVILEGE
    } else {
        EXECLIST_DESC_VALID | EXECLIST_DESC_LEGACY_32B | EXECLIST_DESC_PRIVILEGE
    };
    let lrca = context_lrca_ggtt & EXECLIST_DESC_LRCA_MASK;
    ((ctx_id as u64) << 32) | lrca | flags
}

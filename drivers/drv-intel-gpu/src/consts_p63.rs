#![forbid(unsafe_code)]

//! Intel Gen9.5 / Gen12 Display Engine register offsets (pipes, transcoders, planes,
//! cursors, IRQs) and Command Engine (`RCS0`/`BCS0`/`VCS0`/`VECS0`), Execlist, and
//! MI / `PIPE_CONTROL` opcodes.

pub const PIPE_REG_STRIDE: usize = 0x1000;
pub const TRANSCODER_A_OFFSET: usize = 0x0000;
pub const TRANSCODER_EDP_OFFSET: usize = 0xF000;

/// ADL-P display workarounds.
pub const CHICKEN_MISC_2: usize = 0x0004_2084;
/// Bit 30: Bypass Display Page Table (DPT) for linear GGTT scanout on ADL-P.
pub const CHICKEN_MISC_2_ADLP_BYPASS_DPT: u32 = 1 << 30;
pub const PIPE_ARB_CTL_BASE: usize = 0x0007_0028;
/// Bit 13: ADL-P `Wa_22012358565`.
pub const PIPE_ARB_CTL_WA_22012358565: u32 = 1 << 13;

/// Transcoder timing & configuration registers (add `transcoder_offset`).
pub const TRANS_HTOTAL_BASE: usize = 0x0006_0000;
pub const TRANS_HBLANK_BASE: usize = 0x0006_0004;
pub const TRANS_HSYNC_BASE: usize = 0x0006_0008;
pub const TRANS_VTOTAL_BASE: usize = 0x0006_000C;
pub const TRANS_VBLANK_BASE: usize = 0x0006_0010;
pub const TRANS_VSYNC_BASE: usize = 0x0006_0014;
/// Pipe source image size register (add `pipe * 0x1000`).
pub const PIPE_SRCSZ_BASE: usize = 0x0006_001C;
pub const TRANS_DDI_FUNC_CTL_BASE: usize = 0x0006_0400;
pub const PIPECONF_BASE: usize = 0x0007_0008;

pub const TRANS_DDI_FUNC_ENABLE: u32 = 1 << 31;
pub const TRANS_DDI_MODE_DP_SST: u32 = 2 << 24;
pub const TRANS_DDI_BPC_8: u32 = 0 << 20;
pub const PIPECONF_ENABLE: u32 = 1 << 31;
pub const PIPECONF_STATE_ACTIVE: u32 = 1 << 30;

/// Primary plane registers (add `pipe * 0x1000`).
pub const PLANE_CTL_BASE: usize = 0x0007_0180;
pub const PLANE_STRIDE_BASE: usize = 0x0007_0188;
pub const PLANE_POS_BASE: usize = 0x0007_018C;
pub const PLANE_SIZE_BASE: usize = 0x0007_0190;
pub const PLANE_SURF_BASE: usize = 0x0007_019C;
pub const PLANE_OFFSET_BASE: usize = 0x0007_01A4;

pub const PLANE_CTL_ENABLE: u32 = 1 << 31;
pub const PLANE_CTL_FORMAT_BGRA8888: u32 = 0x0400_0000;
pub const PLANE_CTL_TILED_LINEAR: u32 = 0;
/// ADL-P `PLANE_CTL` arbitration slots `[30:28]` (default 1 slot).
pub const PLANE_CTL_ADLP_ARB_SLOTS_MASK: u32 = 0x7 << 28;
pub const PLANE_CTL_ADLP_ARB_SLOTS_DEFAULT: u32 = 1 << 28;
pub const PLANE_SURF_ADDR_MASK: u32 = !0x0FFFu32;

/// Hardware cursor registers (add `pipe * 0x1000`).
pub const CUR_CTL_BASE: usize = 0x0007_0080;
pub const CUR_BASE_BASE: usize = 0x0007_0084;
pub const CUR_POS_BASE: usize = 0x0007_0088;

pub const CUR_CTL_DISABLED: u32 = 0x0000_0000;
pub const CUR_CTL_MODE_64X64_ARGB: u32 = 0x0000_0027;
pub const CUR_CTL_MODE_128X128_ARGB: u32 = 0x0000_0022;
pub const CUR_CTL_MODE_256X256_ARGB: u32 = 0x0000_0023;
pub const CUR_CTL_ADLP_ENABLE_BIT28: u32 = 1 << 28;
pub const CUR_POS_Y_SIGN: u32 = 1 << 31;
pub const CUR_POS_X_SIGN: u32 = 1 << 15;
pub const CUR_POS_COORD_MASK: u32 = 0x1FFF;
pub const CUR_BASE_ADDR_MASK: u32 = !0x0FFFu32;

/// Display Master & Per-Pipe IRQ registers.
pub const GEN8_MASTER_IRQ: usize = 0x0004_4200;
pub const GEN8_MASTER_IRQ_ENABLE: u32 = 1 << 31;
pub const GEN8_DE_PIPE_IRQ_SHIFT: u32 = 16;

pub const GEN11_GFX_MSTR_IRQ: usize = 0x0019_0010;
pub const GEN11_MASTER_IRQ_ENABLE: u32 = 1 << 31;
pub const GEN11_DISPLAY_IRQ: u32 = 1 << 16;

pub const DE_PIPE_ISR_BASE: usize = 0x0004_4400;
pub const DE_PIPE_IMR_BASE: usize = 0x0004_4404;
pub const DE_PIPE_IIR_BASE: usize = 0x0004_4408;
pub const DE_PIPE_IER_BASE: usize = 0x0004_440C;
pub const DE_PIPE_IRQ_STRIDE: usize = 0x10;
pub const DE_PIPE_VBLANK: u32 = 1 << 0;
pub const DE_PIPE_FLIP_DONE: u32 = 1 << 3;

pub const RCS0_MMIO_BASE: usize = 0x0000_2000;
pub const BCS0_MMIO_BASE: usize = 0x0002_2000;
pub const VCS0_GEN9_MMIO_BASE: usize = 0x0001_2000;
pub const VECS0_GEN9_MMIO_BASE: usize = 0x0001_A000;
pub const VCS0_GEN12_MMIO_BASE: usize = 0x001C_0000;
pub const VECS0_GEN12_MMIO_BASE: usize = 0x001C_8000;

/// Engine-relative ring and execlist register offsets.
pub const RING_TAIL_OFF: usize = 0x030;
pub const RING_HEAD_OFF: usize = 0x034;
pub const RING_START_OFF: usize = 0x038;
pub const RING_CTL_OFF: usize = 0x03C;
pub const RING_HWS_PGA_OFF: usize = 0x080;
pub const RING_ELSP_OFF: usize = 0x230;
pub const RING_CTX_CTRL_OFF: usize = 0x244;
pub const RING_PDP0_LDW_OFF: usize = 0x270;
pub const RING_PDP0_UDW_OFF: usize = 0x274;
pub const RING_ELSQ_LO_OFF: usize = 0x510;
pub const RING_ELSQ_HI_OFF: usize = 0x514;
pub const RING_ELSQ_CTL_OFF: usize = 0x550;

pub const ELSQ_CTL_LOAD: u32 = 0x0000_0001;
pub const RING_CTX_CTRL_INIT: u32 = 0x0009_0009;
pub const RING_CTL_ENABLE: u32 = 0x0000_0001;

/// Execlist context descriptor flags.
pub const EXECLIST_DESC_VALID: u64 = 1 << 0;
pub const EXECLIST_DESC_LEGACY_32B: u64 = 1 << 3;
pub const EXECLIST_DESC_GEN12_64B: u64 = 3 << 3;
pub const EXECLIST_DESC_PRIVILEGE: u64 = 1 << 8;
pub const EXECLIST_DESC_LRCA_MASK: u64 = 0xFFFF_F000;

/// Memory Interface (MI) & `PIPE_CONTROL` opcodes and flags.
pub const MI_NOOP: u32 = 0x0000_0000;
pub const MI_BATCH_BUFFER_END: u32 = 0x0500_0000;
pub const MI_LOAD_REGISTER_IMM_1: u32 = 0x1100_0001;
pub const MI_LOAD_REGISTER_IMM_BASE: u32 = 0x1100_0000;
pub const MI_STORE_DATA_IMM_QWORD: u32 = 0x1040_0003;
pub const MI_FLUSH_DW_QWORD: u32 = 0x1300_4003;
pub const MI_BATCH_BUFFER_START_GGTT: u32 = 0x1880_0001;
pub const GFX_OP_PIPE_CONTROL_6DW: u32 = 0x7A00_0004;

pub const PIPE_CONTROL_GLOBAL_GTT_IVB: u32 = 1 << 2;
pub const PIPE_CONTROL_DC_FLUSH_ENABLE: u32 = 1 << 5;
pub const PIPE_CONTROL_HDC_PIPELINE_FLUSH: u32 = 1 << 9;
pub const PIPE_CONTROL_RENDER_TARGET_CACHE_FLUSH: u32 = 1 << 12;
pub const PIPE_CONTROL_DEPTH_STALL: u32 = 1 << 13;
pub const PIPE_CONTROL_POST_SYNC_WRITE_IMM: u32 = 1 << 14;
pub const PIPE_CONTROL_CS_STALL: u32 = 1 << 20;

pub const LRC_PAGE_DWORDS: usize = 1024;
pub const DEFAULT_RING_BYTES: u32 = 16 * 1024;
pub const MAX_RESOURCE_GGTT_PAGES: usize = 4096;

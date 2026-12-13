//! Isolated Intel Gen9.5 (KBL/CFL/CML) & Gen12 (TGL/ADL-P/RPL-P) hardware constants,
//! PCI IDs, `AAPL,ig-platform-id` metadata, MMIO register offsets, bitmasks, and
//! MI / `PIPE_CONTROL` opcodes.

use bus_pcie::PciMatchRule;

// ============================================================================
// PCI Identification & Configuration Space Offsets
// ============================================================================

pub const INTEL_VENDOR_ID: u16 = 0x8086;
pub const PCI_CLASS_DISPLAY: u8 = 0x03;

/// PCIe match table matching all Intel Display controllers (`0x8086`, class `0x03`);
/// exact generation filtering happens in `probe()` via `classify_intel_device_id`.
pub static INTEL_GPU_PCI_MATCH_TABLE: [PciMatchRule; 1] = [PciMatchRule {
    vendor_id: Some(INTEL_VENDOR_ID),
    device_id: None,
    class_code: Some(PCI_CLASS_DISPLAY),
    subclass: None,
    prog_if: None,
}];

/// Intel Graphics Control (`MGGC` / `GGC`) 16-bit PCI config register offset.
pub const PCI_CFG_MGGC: usize = 0x50;
/// Base of GTT Stolen Memory (`BGSM`) 32-bit PCI config register offset (Gen9.5 / Gen12 TGL).
pub const PCI_CFG_BGSM: usize = 0xB4;
/// Base of Data Stolen Memory (`BDSM`) 64-bit PCI config register offsets (Gen12.2 ADL-P).
pub const PCI_CFG_BDSM_LO: usize = 0xC0;
pub const PCI_CFG_BDSM_HI: usize = 0xC4;

/// `MGGC` GMS (Graphics Mode Select) bitfield `[15:8]` and GGMS `[7:6]`.
pub const MGGC_GMS_SHIFT: u16 = 8;
pub const MGGC_GMS_MASK: u16 = 0xFF;
pub const MGGC_GGMS_SHIFT: u16 = 6;
pub const MGGC_GGMS_MASK: u16 = 0x03;

pub const MGGC_GMS_32MB_STEP: u64 = 32 * 1024 * 1024;
pub const MGGC_GMS_4MB_STEP: u64 = 4 * 1024 * 1024;
pub const MGGC_GMS_4MB_START: u8 = 0xF0;
pub const MGGC_GMS_4MB_END: u8 = 0xFE;

pub const GGTT_SIZE_2MB: u64 = 2 * 1024 * 1024;
pub const GGTT_SIZE_4MB: u64 = 4 * 1024 * 1024;
pub const GGTT_SIZE_8MB: u64 = 8 * 1024 * 1024;

pub const BGSM_ADDR_MASK: u32 = 0xFFF0_0000;
pub const BDSM_ADDR_MASK: u64 = !0x000F_FFFFu64;

// ============================================================================
// Intel GPU Generation, PCI IDs & macOS Metal/GL Metadata
// ============================================================================

/// Supported experimental Intel integrated GPU hardware generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelGpuGen {
    Gen9_5KblCfl,
    Gen12Tgl,
    Gen12_2AdlP,
}

impl IntelGpuGen {
    #[inline]
    pub const fn is_gen12(self) -> bool {
        matches!(self, Self::Gen12Tgl | Self::Gen12_2AdlP)
    }

    #[inline]
    pub const fn is_adlp(self) -> bool {
        matches!(self, Self::Gen12_2AdlP)
    }

    #[inline]
    pub const fn pipe_count(self) -> u32 {
        match self {
            Self::Gen9_5KblCfl => 3,
            Self::Gen12Tgl | Self::Gen12_2AdlP => 4,
        }
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gen9_5KblCfl => "Gen9.5-KBL-CFL",
            Self::Gen12Tgl => "Gen12-TGL",
            Self::Gen12_2AdlP => "Gen12.2-ADL-P",
        }
    }
}

/// Static Intel platform identity and macOS IOGraphics / Metal / OpenGL metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelPlatformInfo {
    pub device_id: u16,
    pub gen: IntelGpuGen,
    pub ig_platform_id: u32,
    pub model_name: &'static str,
    pub metal_plugin_name: &'static str,
    pub iogl_bundle_name: &'static str,
    pub renderer_id: u32,
}

pub const METAL_PLUGIN_KBL: &str = "AppleIntelKBLGraphicsMTLDriver";
pub const IOGL_BUNDLE_KBL: &str = "AppleIntelKBLGraphicsGLDriver";
pub const RENDERER_ID_KBL: u32 = 0x0102_0400;

pub const METAL_PLUGIN_TGL: &str = "AppleIntelTGLGraphicsMTLDriver";
pub const IOGL_BUNDLE_TGL: &str = "AppleIntelTGLGraphicsGLDriver";
pub const RENDERER_ID_TGL: u32 = 0x0102_0406;

// Gen9.5 KBL PCI Device IDs
pub const INTEL_DEV_KBL_HD630_DT: u16 = 0x5912;
pub const INTEL_DEV_KBL_HD620: u16 = 0x5916;
pub const INTEL_DEV_KBL_HD630_MB: u16 = 0x591B;
pub const INTEL_DEV_KBL_HD615_ULX: u16 = 0x591C;
pub const INTEL_DEV_KBL_HD615: u16 = 0x591E;
pub const INTEL_DEV_KBL_IRIS640_ALT: u16 = 0x5923;
pub const INTEL_DEV_KBL_IRIS640: u16 = 0x5926;
pub const INTEL_DEV_KBL_IRIS650: u16 = 0x5927;
pub const INTEL_DEV_AML_UHD617: u16 = 0x87C0;

// Gen9.5 CFL / CML PCI Device IDs
pub const INTEL_DEV_CFL_UHD630_S1: u16 = 0x3E91;
pub const INTEL_DEV_CFL_UHD630_DT: u16 = 0x3E92;
pub const INTEL_DEV_CFL_UHD630_S2: u16 = 0x3E98;
pub const INTEL_DEV_CFL_UHD630_MB: u16 = 0x3E9B;
pub const INTEL_DEV_CFL_IRIS655: u16 = 0x3EA5;
pub const INTEL_DEV_CFL_IRIS645: u16 = 0x3EA6;
pub const INTEL_DEV_CML_UHD_U: u16 = 0x9B41;
pub const INTEL_DEV_CML_UHD_H: u16 = 0x9BC4;
pub const INTEL_DEV_CML_UHD630_S1: u16 = 0x9BC5;
pub const INTEL_DEV_CML_UHD630_S2: u16 = 0x9BC8;
pub const INTEL_DEV_CML_UHD_U2: u16 = 0x9BCA;
pub const INTEL_DEV_CML_UHD_U3: u16 = 0x9BCC;

// Gen12 TGL PCI Device IDs
pub const INTEL_DEV_TGL_SIM: u16 = 0xFF20;
pub const INTEL_DEV_TGL_GT2_A: u16 = 0x9A40;
pub const INTEL_DEV_TGL_GT2_B: u16 = 0x9A48;
pub const INTEL_DEV_TGL_IRIS_XE: u16 = 0x9A49;

// Gen12.2 ADL-P / RPL-P PCI Device IDs
pub const INTEL_DEV_ADLP_GT2_A0: u16 = 0x46A0;
pub const INTEL_DEV_ADLP_GT2_A1: u16 = 0x46A1;
pub const INTEL_DEV_ADLP_GT2_A2: u16 = 0x46A2;
pub const INTEL_DEV_ADLP_GT2_A3: u16 = 0x46A3;
pub const INTEL_DEV_ADLP_IRIS_XE: u16 = 0x46A6;
pub const INTEL_DEV_ADLP_GT2_A8: u16 = 0x46A8;
pub const INTEL_DEV_ADLP_GT2_AA: u16 = 0x46AA;
pub const INTEL_DEV_ADLP_GT1_B0: u16 = 0x46B0;
pub const INTEL_DEV_ADLP_GT1_B1: u16 = 0x46B1;
pub const INTEL_DEV_ADLP_GT1_B2: u16 = 0x46B2;
pub const INTEL_DEV_ADLP_GT1_B3: u16 = 0x46B3;
pub const INTEL_DEV_ADLP_GT1_C0: u16 = 0x46C0;
pub const INTEL_DEV_ADLP_GT1_C1: u16 = 0x46C1;
pub const INTEL_DEV_ADLP_GT1_C2: u16 = 0x46C2;
pub const INTEL_DEV_ADLP_GT1_C3: u16 = 0x46C3;
pub const INTEL_DEV_ADLP_GT1_26: u16 = 0x4626;
pub const INTEL_DEV_ADLP_GT1_28: u16 = 0x4628;
pub const INTEL_DEV_ADLP_GT1_2A: u16 = 0x462A;
pub const INTEL_DEV_RPLP_IRIS_XE: u16 = 0xA7A0;

// AAPL,ig-platform-id values
pub const IG_PLATFORM_KBL_5912: u32 = 0x5912_0000;
pub const IG_PLATFORM_KBL_5916: u32 = 0x5916_0000;
pub const IG_PLATFORM_KBL_591B: u32 = 0x591B_0000;
pub const IG_PLATFORM_KBL_591C: u32 = 0x591C_0000;
pub const IG_PLATFORM_KBL_591E: u32 = 0x591E_0000;
pub const IG_PLATFORM_KBL_5923: u32 = 0x5923_0000;
pub const IG_PLATFORM_KBL_5926: u32 = 0x5926_0000;
pub const IG_PLATFORM_KBL_5927: u32 = 0x5927_0000;
pub const IG_PLATFORM_CFL_3E91: u32 = 0x3E91_0000;
pub const IG_PLATFORM_CFL_3E92: u32 = 0x3E92_0000;
pub const IG_PLATFORM_CFL_3E98: u32 = 0x3E98_0000;
pub const IG_PLATFORM_CFL_3E9B: u32 = 0x3E9B_0000;
pub const IG_PLATFORM_CFL_3EA5: u32 = 0x3EA5_0009;
pub const IG_PLATFORM_TGL_9A49: u32 = 0x9A49_0000;
pub const IG_PLATFORM_ADLP_46A6: u32 = 0x46A6_0000;

/// Default reported unified VRAM size (in MiB) matching macOS Intel iGPU conventions.
pub const INTEL_DEFAULT_VRAM_MB: u32 = 1536;

const fn kbl_platform(
    device_id: u16,
    ig_platform_id: u32,
    model_name: &'static str,
) -> IntelPlatformInfo {
    IntelPlatformInfo {
        device_id,
        gen: IntelGpuGen::Gen9_5KblCfl,
        ig_platform_id,
        model_name,
        metal_plugin_name: METAL_PLUGIN_KBL,
        iogl_bundle_name: IOGL_BUNDLE_KBL,
        renderer_id: RENDERER_ID_KBL,
    }
}

const fn tgl_platform(device_id: u16, model_name: &'static str) -> IntelPlatformInfo {
    IntelPlatformInfo {
        device_id,
        gen: IntelGpuGen::Gen12Tgl,
        ig_platform_id: IG_PLATFORM_TGL_9A49,
        model_name,
        metal_plugin_name: METAL_PLUGIN_TGL,
        iogl_bundle_name: IOGL_BUNDLE_TGL,
        renderer_id: RENDERER_ID_TGL,
    }
}

const fn adlp_platform(device_id: u16, model_name: &'static str) -> IntelPlatformInfo {
    IntelPlatformInfo {
        device_id,
        gen: IntelGpuGen::Gen12_2AdlP,
        ig_platform_id: IG_PLATFORM_ADLP_46A6,
        model_name,
        metal_plugin_name: METAL_PLUGIN_TGL,
        iogl_bundle_name: IOGL_BUNDLE_TGL,
        renderer_id: RENDERER_ID_TGL,
    }
}

/// Classifies an Intel PCI `device_id` (`vendor == 0x8086`) into a supported Gen9.5 / Gen12 / ADL-P platform.
pub const fn classify_intel_device_id(device_id: u16) -> Option<IntelPlatformInfo> {
    match device_id {
        // Gen9.5 Kaby Lake
        INTEL_DEV_KBL_HD630_DT => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_5912,
            "Intel HD Graphics 630",
        )),
        INTEL_DEV_KBL_HD620 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_5916,
            "Intel HD Graphics 620",
        )),
        INTEL_DEV_KBL_HD630_MB => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_591B,
            "Intel HD Graphics 630 Mobile",
        )),
        INTEL_DEV_KBL_HD615_ULX => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_591C,
            "Intel HD Graphics 615",
        )),
        INTEL_DEV_KBL_HD615 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_591E,
            "Intel HD Graphics 615",
        )),
        INTEL_DEV_KBL_IRIS640_ALT => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_5923,
            "Intel Iris Plus Graphics 640",
        )),
        INTEL_DEV_KBL_IRIS640 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_5926,
            "Intel Iris Plus Graphics 640",
        )),
        INTEL_DEV_KBL_IRIS650 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_5927,
            "Intel Iris Plus Graphics 650",
        )),
        INTEL_DEV_AML_UHD617 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_KBL_591E,
            "Intel UHD Graphics 617",
        )),
        // Gen9.5 Coffee Lake / Comet Lake
        INTEL_DEV_CFL_UHD630_S1 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E91,
            "Intel UHD Graphics 630 Desktop",
        )),
        INTEL_DEV_CFL_UHD630_DT => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E92,
            "Intel UHD Graphics 630 Desktop",
        )),
        INTEL_DEV_CFL_UHD630_S2 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E98,
            "Intel UHD Graphics 630 Desktop",
        )),
        INTEL_DEV_CFL_UHD630_MB => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E9B,
            "Intel UHD Graphics 630 Mobile",
        )),
        INTEL_DEV_CFL_IRIS655 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3EA5,
            "Intel Iris Plus Graphics 655",
        )),
        INTEL_DEV_CFL_IRIS645 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3EA5,
            "Intel Iris Plus Graphics 645",
        )),
        INTEL_DEV_CML_UHD_U | INTEL_DEV_CML_UHD_U2 | INTEL_DEV_CML_UHD_U3 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3EA5,
            "Intel UHD Graphics (Comet Lake)",
        )),
        INTEL_DEV_CML_UHD_H => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E9B,
            "Intel UHD Graphics 630 (Comet Lake)",
        )),
        INTEL_DEV_CML_UHD630_S1 | INTEL_DEV_CML_UHD630_S2 => Some(kbl_platform(
            device_id,
            IG_PLATFORM_CFL_3E92,
            "Intel UHD Graphics 630 (Comet Lake)",
        )),
        // Gen12 Tiger Lake
        INTEL_DEV_TGL_SIM => Some(tgl_platform(device_id, "Intel Xe Graphics (Tiger Lake)")),
        INTEL_DEV_TGL_GT2_A | INTEL_DEV_TGL_GT2_B | INTEL_DEV_TGL_IRIS_XE => Some(tgl_platform(
            device_id,
            "Intel Iris Xe Graphics (Tiger Lake)",
        )),
        // Gen12.2 Alder Lake-P / Raptor Lake-P
        INTEL_DEV_ADLP_GT2_A0
        | INTEL_DEV_ADLP_GT2_A1
        | INTEL_DEV_ADLP_GT2_A2
        | INTEL_DEV_ADLP_GT2_A3
        | INTEL_DEV_ADLP_IRIS_XE
        | INTEL_DEV_ADLP_GT2_A8
        | INTEL_DEV_ADLP_GT2_AA
        | INTEL_DEV_ADLP_GT1_B0..=INTEL_DEV_ADLP_GT1_B3
        | INTEL_DEV_ADLP_GT1_C0..=INTEL_DEV_ADLP_GT1_C3
        | INTEL_DEV_ADLP_GT1_26
        | INTEL_DEV_ADLP_GT1_28
        | INTEL_DEV_ADLP_GT1_2A => Some(adlp_platform(
            device_id,
            "Intel Iris Xe Graphics (Alder Lake-P)",
        )),
        INTEL_DEV_RPLP_IRIS_XE => Some(adlp_platform(
            device_id,
            "Intel Iris Xe Graphics (Raptor Lake-P)",
        )),
        _ => None,
    }
}

// ============================================================================
// BAR0 (GTTMMADR) Layout, GGTT, PAT & Forcewake Registers
// ============================================================================

pub const BAR0_MMIO_LEN: usize = 0x0080_0000;
pub const BAR0_GGTT_OFFSET: usize = 0x0080_0000;
pub const BAR0_GGTT_LEN: usize = 0x0080_0000;
pub const BAR0_TOTAL_LEN: usize = 0x0100_0000;

/// Safe starting GGTT virtual address past reserved BIOS / stolen scanout region.
pub const GGTT_ALLOC_BASE: u64 = 0x0020_0000;
pub const GGTT_PAGE_SIZE: u64 = 4096;
pub const GGTT_PTE_BYTES: usize = 8;
pub const GGTT_PTE_VALID: u64 = 1 << 0;
/// Bit 1 (`LM` = Local/Discrete VRAM): MUST remain `0` on integrated Gen12 / ADL-P!
pub const GGTT_PTE_GEN12_LM: u64 = 1 << 1;
pub const GGTT_PTE_PAT_SHIFT: u64 = 3;
pub const GGTT_PTE_PAT_MASK: u64 = 0x3;
pub const GGTT_PTE_ADDR_MASK: u64 = 0x007F_FFFF_F000;
/// Graphics TLB / GGTT posting flush register (`GFX_FLSH_CNTL_GEN6`).
pub const GFX_FLSH_CNTL_GEN6: usize = 0x0010_1008;

/// Forcewake request/ACK MMIO registers.
pub const FORCEWAKE_RENDER_REQ: usize = 0x0000_A278;
pub const FORCEWAKE_RENDER_ACK: usize = 0x0000_0D84;
pub const FORCEWAKE_MEDIA_GEN9_REQ: usize = 0x0000_A270;
pub const FORCEWAKE_MEDIA_GEN9_ACK: usize = 0x0000_0D88;
pub const FORCEWAKE_BLITTER_REQ: usize = 0x0000_A188;
pub const FORCEWAKE_BLITTER_ACK: usize = 0x0013_0044;
pub const FORCEWAKE_VCS0_GEN12_REQ: usize = 0x0000_A540;
pub const FORCEWAKE_VCS0_GEN12_ACK: usize = 0x0000_0D50;
pub const FORCEWAKE_VCS2_GEN12_REQ: usize = 0x0000_A548;
pub const FORCEWAKE_VCS2_GEN12_ACK: usize = 0x0000_0D58;
pub const FORCEWAKE_VECS0_GEN12_REQ: usize = 0x0000_A560;
pub const FORCEWAKE_VECS0_GEN12_ACK: usize = 0x0000_0D70;

pub const FORCEWAKE_KERNEL_BIT: u32 = 0;
pub const FORCEWAKE_POLL_LIMIT: usize = 50_000;

/// PAT programming registers & values.
pub const GEN9_PAT_LOW_REG: usize = 0x0000_40E0;
pub const GEN9_PAT_HIGH_REG: usize = 0x0000_40E4;
pub const GEN9_PAT_LOW_VAL: u32 = 0x0007_0406;
pub const GEN9_PAT_HIGH_VAL: u32 = 0x0000_0003;

pub const GEN12_PAT_BASE_REG: usize = 0x0000_4800;
pub const GEN12_PAT_VALUES: [u32; 8] = [3, 0, 3, 3, 3, 3, 3, 3];

// ============================================================================
// Display Engine Registers (Pipes, Transcoders, Planes, Cursors, IRQs)
// ============================================================================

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

// ============================================================================
// Command Engine (RCS0 / BCS0 / VCS0 / VECS0), Execlist & MI / PIPE_CONTROL
// ============================================================================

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

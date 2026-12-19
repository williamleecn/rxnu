#![forbid(unsafe_code)]

//! Isolated Intel Gen9.5 (KBL/CFL/CML) & Gen12 (TGL/ADL-P/RPL-P) hardware constants,
//! PCI IDs, `AAPL,ig-platform-id` metadata, MMIO register offsets, bitmasks, and
//! MI / `PIPE_CONTROL` opcodes.

#[path = "consts_p63.rs"]
mod consts_p63;
pub use self::consts_p63::*;

use bus_pcie::PciMatchRule;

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
        INTEL_DEV_TGL_SIM => Some(tgl_platform(device_id, "Intel Xe Graphics (Tiger Lake)")),
        INTEL_DEV_TGL_GT2_A | INTEL_DEV_TGL_GT2_B | INTEL_DEV_TGL_IRIS_XE => Some(tgl_platform(
            device_id,
            "Intel Iris Xe Graphics (Tiger Lake)",
        )),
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

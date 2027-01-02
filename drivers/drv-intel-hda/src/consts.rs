//! Intel High Definition Audio Specification Rev 1.0a (`ICH9` / `ICH6` / `PCH`)
//! MMIO Registers, CORB/RIRB Verb Opcodes, Codec Parameter IDs, BDL Descriptors,
//! and Intel VT-d IOMMU Domain `13` Constants (`Stage M53` — `v9.3.0`).

/// Intel PCI Vendor ID (`0x8086`).
pub const INTEL_PCI_VENDOR_ID: u16 = 0x8086;
/// Intel ICH9 HD Audio Controller (`QEMU -device ich9-intel-hda`, `8086:293e`).
pub const ICH9_HDA_DEV_ID: u16 = 0x293E;
/// Intel ICH6 HD Audio Controller (`QEMU -device intel-hda`, `8086:2668`).
pub const ICH6_HDA_DEV_ID: u16 = 0x2668;
/// Intel ICH10 HD Audio Controller (`8086:3a3e`).
pub const ICH10_HDA_DEV_ID: u16 = 0x3A3E;
/// Intel 6-Series / Cougar Point PCH HD Audio Controller (`8086:1c20`).
pub const PCH_CPT_HDA_DEV_ID: u16 = 0x1C20;

/// Isolated Intel VT-d IOMMU Domain ID for `drv-intel-hda` (`1..12` used by other PCIe subsystems).
pub const INTEL_HDA_VTD_DOMAIN_ID: u16 = 13;
/// Base IOVA (`0x3600_0000`) mapped inside Intel VT-d Domain `13`:
/// - `0x3600_0000`: Control DMA Page (`CORB` `[0x000..0x400]`, `RIRB` `[0x400..0xC00]`, `BDL` `[0xC00..0xC40]`)
/// - `0x3600_1000..0x3600_5000`: 4 x 4 KiB (`16 KiB`) Cyclic PCM Playback Ring Buffer
pub const INTEL_HDA_IOVA_BASE: u64 = 0x3600_0000;

pub const HDA_CORB_PAGE_OFFSET: usize = 0x000;
pub const HDA_RIRB_PAGE_OFFSET: usize = 0x400;
pub const HDA_BDL_PAGE_OFFSET: usize = 0xC00;

pub const HDA_CORB_MAX_ENTRIES: usize = 256;
pub const HDA_RIRB_MAX_ENTRIES: usize = 256;
pub const HDA_BDL_ENTRIES: usize = 4;
pub const HDA_PCM_PAGE_BYTES: usize = 4096;
pub const HDA_PCM_RING_BYTES: usize = HDA_BDL_ENTRIES * HDA_PCM_PAGE_BYTES;

// Global HDA Controller BAR0 MMIO Registers (Intel HDA 1.0a Section 3.3)
pub const REG_HDA_GCAP: usize = 0x00;
pub const REG_HDA_VMIN: usize = 0x02;
pub const REG_HDA_VMAJ: usize = 0x03;
pub const REG_HDA_GCTL: usize = 0x08;
pub const REG_HDA_WAKEEN: usize = 0x0C;
pub const REG_HDA_STATESTS: usize = 0x0E;
pub const REG_HDA_INTCTL: usize = 0x20;
pub const REG_HDA_INTSTS: usize = 0x24;
pub const REG_HDA_SSYNC: usize = 0x38;

pub const REG_HDA_CORBLBASE: usize = 0x40;
pub const REG_HDA_CORBUBASE: usize = 0x44;
pub const REG_HDA_CORBWP: usize = 0x48;
pub const REG_HDA_CORBRP: usize = 0x4A;
pub const REG_HDA_CORBCTL: usize = 0x4C;
pub const REG_HDA_CORBSTS: usize = 0x4D;
pub const REG_HDA_CORBSIZE: usize = 0x4E;

pub const REG_HDA_RIRBLBASE: usize = 0x50;
pub const REG_HDA_RIRBUBASE: usize = 0x54;
pub const REG_HDA_RIRBWP: usize = 0x58;
pub const REG_HDA_RINTCNT: usize = 0x5A;
pub const REG_HDA_RIRBCTL: usize = 0x5C;
pub const REG_HDA_RIRBSTS: usize = 0x5D;
pub const REG_HDA_RIRBSIZE: usize = 0x5E;

pub const REG_HDA_DPLBASE: usize = 0x70;
pub const REG_HDA_DPUBASE: usize = 0x74;

// Stream Descriptor Register Block (`0x80 + stream_index * 0x20`)
pub const REG_HDA_SD_BASE: usize = 0x80;
pub const REG_HDA_SD_STRIDE: usize = 0x20;
/// Note: QEMU `intel-hda` implements `SD_CTL` (`+0x00`) as a 32-bit (`u32`) register combining
/// 24-bit `SDnCTL` in `[23:0]` and 8-bit `SDnSTS` (`W1C` `[28:26]`) in `[31:24]`.
pub const SD_OFF_CTL_STS: usize = 0x00;
pub const SD_OFF_LPIB: usize = 0x04;
pub const SD_OFF_CBL: usize = 0x08;
pub const SD_OFF_LVI: usize = 0x0C;
pub const SD_OFF_FIFOS: usize = 0x10;
pub const SD_OFF_FMT: usize = 0x12;
pub const SD_OFF_BDLPL: usize = 0x18;
pub const SD_OFF_BDLPU: usize = 0x1C;

// Controller & Ring Bitfields
pub const GCTL_CRST: u32 = 1 << 0;
pub const INTCTL_GIE: u32 = 1 << 31;
pub const INTCTL_CIE: u32 = 1 << 30;
pub const CORBRP_RST: u16 = 1 << 15;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const CORBCTL_RUN: u8 = 1 << 1;
pub const RIRBCTL_IRQ_EN: u8 = 1 << 0;
pub const RIRBCTL_DMA_EN: u8 = 1 << 1;
pub const RIRBSTS_W1C_ALL: u8 = 0x05;

pub const RING_SIZE_CAP_256: u8 = 0x40;
pub const RING_SIZE_CAP_16: u8 = 0x20;
pub const RING_SIZE_SEL_256: u8 = 0x02;
pub const RING_SIZE_SEL_16: u8 = 0x01;
pub const RING_SIZE_SEL_2: u8 = 0x00;

pub const SD_CTL_SRST: u32 = 1 << 0;
pub const SD_CTL_RUN: u32 = 1 << 1;
pub const SD_CTL_IOCE: u32 = 1 << 2;
pub const SD_CTL_FEIE: u32 = 1 << 3;
pub const SD_CTL_DEIE: u32 = 1 << 4;
pub const SD_CTL_STRM_SHIFT: u32 = 20;
pub const SD_STS_W1C_MASK: u32 = 0x1C00_0000;

// HDA Codec Verbs & Parameters (Intel HDA 1.0a Section 7.3)
pub const AC_NODE_ROOT: u8 = 0x00;
pub const AC_VERB_GET_PARAMETER: u16 = 0x0F00;
pub const AC_VERB_SET_CONNECT_SEL: u16 = 0x0701;
pub const AC_VERB_SET_POWER_STATE: u16 = 0x0705;
pub const AC_VERB_SET_CHANNEL_STREAMID: u16 = 0x0706;
pub const AC_VERB_SET_PIN_WIDGET_CONTROL: u16 = 0x0707;
pub const AC_VERB_SET_EAPD_BTLENABLE: u16 = 0x070C;
/// 4-bit verb (`0x2` -> `0x2_0000` in 20-bit verb+payload field) for `Set Converter Format`.
pub const AC_VERB4_SET_STREAM_FORMAT: u8 = 0x02;
/// 4-bit verb (`0x3` -> `0x3_0000` in 20-bit verb+payload field) for `Set Amplifier Gain/Mute`.
pub const AC_VERB4_SET_AMP_GAIN_MUTE: u8 = 0x03;

pub const AC_PAR_VENDOR_ID: u8 = 0x00;
pub const AC_PAR_REVISION_ID: u8 = 0x02;
pub const AC_PAR_NODE_COUNT: u8 = 0x04;
pub const AC_PAR_FUNCTION_TYPE: u8 = 0x05;
pub const AC_PAR_AUDIO_WIDGET_CAP: u8 = 0x09;
pub const AC_PAR_PCM: u8 = 0x0A;
pub const AC_PAR_PIN_CAP: u8 = 0x0C;
pub const AC_PAR_OUT_AMP_CAP: u8 = 0x12;

pub const AC_GRP_AUDIO_FUNCTION: u8 = 0x01;
pub const AC_WID_AUD_OUT: u8 = 0x00;
pub const AC_WID_PIN: u8 = 0x04;
pub const AC_PINCAP_OUT: u32 = 1 << 4;
pub const AC_PINCTL_OUT_EN: u8 = 0x40;
pub const AC_PINCTL_HP_EN: u8 = 0x80;
pub const AC_AMP_SET_OUTPUT_LR: u16 = 0xB000;

// PCM Stream Format Bitfields (`SDnFMT` & `SET_STREAM_FORMAT`)
pub const HDA_FMT_BASE_44K: u16 = 1 << 14;
pub const HDA_FMT_BITS_8: u16 = 0 << 4;
pub const HDA_FMT_BITS_16: u16 = 1 << 4;
pub const HDA_FMT_BITS_20: u16 = 2 << 4;
pub const HDA_FMT_BITS_24: u16 = 3 << 4;
pub const HDA_FMT_BITS_32: u16 = 4 << 4;
/// Default 48 kHz, 16-bit Signed LE, 2-Channel Stereo (`0x0011`).
pub const HDA_DEFAULT_FMT_48K_16B_STEREO: u16 = HDA_FMT_BITS_16 | 0x0001;
pub const HDA_DEFAULT_STREAM_TAG: u8 = 1;
pub const HDA_RESET_POLL_SPINS: usize = 200_000;
pub const HDA_RIRB_POLL_SPINS: usize = 250_000;
/// Maximum real-time wait (`30 ms`) for QEMU virtual audio clock to fetch DMA PCM frames & advance `LPIB`.
pub const HDA_DMA_LPIB_WAIT_NS: u64 = 30_000_000;

// --- Wave 27 Track 2 (Phase 162): Azalia 1.0a Register/Verb/Parameter Parity ---
pub const HDA_REG_OUTPAY: usize = 0x04;
pub const HDA_REG_INPAY: usize = 0x06;
pub const HDA_REG_WAKEEN: usize = REG_HDA_WAKEEN;
pub const HDA_REG_GSTS: usize = 0x10;
pub const HDA_REG_WALCLK: usize = 0x30;
pub const HDA_REG_SSYNC: usize = REG_HDA_SSYNC;
pub const HDA_REG_DPLBASE: usize = REG_HDA_DPLBASE;
pub const HDA_REG_DPUBASE: usize = REG_HDA_DPUBASE;
pub const HDA_SD_FIFOS: usize = SD_OFF_FIFOS;
pub const HDA_SD_BDPL: usize = SD_OFF_BDLPL;
pub const HDA_SD_BDPU: usize = SD_OFF_BDLPU;

// Additional HDA Codec 12-bit & 4-bit Verbs (Intel HDA 1.0a Section 7.3.3)
pub const AC_VERB_PARAMETERS: u16 = 0xF00;
pub const AC_VERB_GET_CONNECT_SEL: u16 = 0xF01;
pub const AC_VERB_GET_CONNECT_LIST: u16 = 0xF02;
pub const AC_VERB_GET_POWER_STATE: u16 = 0xF05;
pub const AC_VERB_GET_CONV: u16 = 0xF06;
pub const AC_VERB_GET_PIN_WIDGET_CONTROL: u16 = 0xF07;
pub const AC_VERB_GET_PIN_SENSE: u16 = 0xF09;
pub const AC_VERB_GET_CONFIG_DEFAULT: u16 = 0xF1C;
pub const AC_VERB_GET_STREAM_FORMAT: u8 = 0xA;
pub const AC_VERB_SET_STREAM_FORMAT: u8 = 0x2;
pub const AC_VERB_GET_AMP_GAIN_MUTE: u8 = 0xB;
pub const AC_VERB_SET_AMP_GAIN_MUTE: u8 = 0x3;

// Additional HDA Codec Parameters (Intel HDA 1.0a Section 7.3.4)
pub const AC_PAR_SUBSYSTEM_ID: u8 = 0x01;
pub const AC_PAR_REV_ID: u8 = 0x02;
pub const AC_PAR_AUDIO_FG_CAP: u8 = 0x08;
pub const AC_PAR_STREAM: u8 = 0x0B;
pub const AC_PAR_AMP_IN_CAP: u8 = 0x0D;
pub const AC_PAR_CONNLIST_LEN: u8 = 0x0E;
pub const AC_PAR_POWER_STATE: u8 = 0x0F;
pub const AC_PAR_AMP_OUT_CAP: u8 = 0x12;

// Additional Audio Widget Types (Intel HDA 1.0a Section 7.3.4.6)
pub const AC_WID_AUD_IN: u8 = 0x1;
pub const AC_WID_AUD_MIX: u8 = 0x2;
pub const AC_WID_AUD_SEL: u8 = 0x3;
pub const AC_WID_POWER: u8 = 0x5;
pub const AC_WID_VOL_KNB: u8 = 0x6;
pub const AC_WID_BEEP: u8 = 0x7;
pub const AC_WID_VENDOR: u8 = 0xF;

// Additional Pin Widget Control bits (Intel HDA 1.0a Section 7.3.3.13)
pub const AC_PINCTL_IN_EN: u8 = 0x20;

/// Encodes a 12-bit HDA CORB command word (`cad[31:28] | nid[27:20] | verb12[19:8] | payload8[7:0]`).
#[inline]
pub const fn encode_hda_corb_verb_12(cad: u8, nid: u8, verb12: u16, payload8: u8) -> u32 {
    (((cad & 0x0F) as u32) << 28)
        | (((nid & 0x7F) as u32) << 20)
        | (((verb12 & 0x0FFF) as u32) << 8)
        | (payload8 as u32)
}

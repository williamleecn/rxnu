#![forbid(unsafe_code)]

//! Wave 29 Track 3 (Phase 177): UEFI Specification 2.10 §12.9 Graphics Output Protocol
//! (`EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID`, pixel formats, BLT operations, 36-byte
//! `EfiGopModeInfoWire` pure LE codec) and DEC VT100/VT220 SGR/DECSET private mode constants.

/// UEFI 2.10 §12.9 `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (16-byte mixed-endian wire form):
/// `9042a9de-23dc-4a38-96fb-7aded080516a`.
pub const EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID: [u8; 16] = [
    0xDE, 0xA9, 0x42, 0x90, 0xDC, 0x23, 0x38, 0x4A, 0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51,
    0x6A,
];

// ---------------------------------------------------------------------------
// UEFI 2.10 §12.9 EFI_GRAPHICS_PIXEL_FORMAT
// ---------------------------------------------------------------------------

pub const EFI_PIXEL_RED_GREEN_BLUE_RESERVED_8BIT_PER_COLOR: u32 = 0;
pub const EFI_PIXEL_BLUE_GREEN_RED_RESERVED_8BIT_PER_COLOR: u32 = 1;
pub const EFI_PIXEL_BIT_MASK: u32 = 2;
pub const EFI_PIXEL_BLT_ONLY: u32 = 3;
pub const EFI_PIXEL_FORMAT_MAX: u32 = 4;

// ---------------------------------------------------------------------------
// UEFI 2.10 §12.9 EFI_GRAPHICS_OUTPUT_BLT_OPERATION
// ---------------------------------------------------------------------------

pub const EFI_BLT_VIDEO_FILL: u32 = 0;
pub const EFI_BLT_VIDEO_TO_BLT_BUFFER: u32 = 1;
pub const EFI_BLT_BUFFER_TO_VIDEO: u32 = 2;
pub const EFI_BLT_VIDEO_TO_VIDEO: u32 = 3;
pub const EFI_BLT_OPERATION_MAX: u32 = 4;

// ---------------------------------------------------------------------------
// 36-Byte Pure LE Wire Codec: `EfiGopModeInfoWire`
// ---------------------------------------------------------------------------

/// 36-byte UEFI 2.10 `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION` wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct EfiGopModeInfoWire {
    pub version: u32,
    pub horizontal_resolution: u32,
    pub vertical_resolution: u32,
    pub pixel_format: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub reserved_mask: u32,
    pub pixels_per_scan_line: u32,
}

impl EfiGopModeInfoWire {
    pub const SIZE: usize = 36;

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.horizontal_resolution.to_le_bytes());
        out[8..12].copy_from_slice(&self.vertical_resolution.to_le_bytes());
        out[12..16].copy_from_slice(&self.pixel_format.to_le_bytes());
        out[16..20].copy_from_slice(&self.red_mask.to_le_bytes());
        out[20..24].copy_from_slice(&self.green_mask.to_le_bytes());
        out[24..28].copy_from_slice(&self.blue_mask.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved_mask.to_le_bytes());
        out[32..36].copy_from_slice(&self.pixels_per_scan_line.to_le_bytes());
        out
    }

    #[inline]
    pub fn from_le_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            version: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            horizontal_resolution: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            vertical_resolution: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pixel_format: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            red_mask: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            green_mask: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            blue_mask: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            reserved_mask: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            pixels_per_scan_line: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
        })
    }

    #[inline]
    pub const fn has_linear_framebuffer(&self) -> bool {
        self.pixel_format != EFI_PIXEL_BLT_ONLY && self.pixel_format < EFI_PIXEL_FORMAT_MAX
    }

    #[inline]
    pub const fn stride_bytes(&self) -> Option<u64> {
        if !self.has_linear_framebuffer() {
            return None;
        }
        Some((self.pixels_per_scan_line as u64) * 4)
    }
}

// ---------------------------------------------------------------------------
// DEC VT100 / VT220 DECSET Private Modes & SGR Attribute Constants
// ---------------------------------------------------------------------------

pub const VT_DECSET_DECCKM: u16 = 1;
pub const VT_DECSET_DECAWM: u16 = 7;
pub const VT_DECSET_DECTCEM: u16 = 25;
pub const VT_DECSET_ALT_SCREEN: u16 = 1049;

pub const VT_SGR_RESET: u16 = 0;
pub const VT_SGR_BOLD: u16 = 1;
pub const VT_SGR_DIM: u16 = 2;
pub const VT_SGR_ITALIC: u16 = 3;
pub const VT_SGR_UNDERLINE: u16 = 4;
pub const VT_SGR_BLINK: u16 = 5;
pub const VT_SGR_REVERSE: u16 = 7;
pub const VT_SGR_HIDDEN: u16 = 8;
pub const VT_SGR_FG_BASE: u16 = 30;
pub const VT_SGR_BG_BASE: u16 = 40;
pub const VT_SGR_BRIGHT_FG_BASE: u16 = 90;
pub const VT_SGR_BRIGHT_BG_BASE: u16 = 100;

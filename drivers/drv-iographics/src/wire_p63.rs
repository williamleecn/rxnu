#![forbid(unsafe_code)]

//! Little-endian macOS 15.2 `IOFBDisplayModeDescription`, `IOHardwareCursorDescriptor`,
//! `IOGBounds`, and `IOColorEntry` wire codecs.

use super::{
    get_u16, get_u32, get_u64, put_u16, put_u32, put_u64, IoDetailedTimingV2, IoDisplayModeInfo,
};
use crate::consts::*;

#[inline]
fn put_i16(dst: &mut [u8], off: usize, v: i16) {
    dst[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_i16(src: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([src[off], src[off + 1]])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoFbDisplayModeDescription {
    pub info: IoDisplayModeInfo,
    pub apple_timing_id: u32,
    pub timing_flags: u32,
    pub detailed: IoDetailedTimingV2,
}

impl IoFbDisplayModeDescription {
    pub fn encode(&self) -> [u8; IO_FB_DISPLAY_MODE_DESC_SIZE] {
        let mut out = [0u8; IO_FB_DISPLAY_MODE_DESC_SIZE];
        out[0..IO_DISPLAY_MODE_INFO_SIZE].copy_from_slice(&self.info.encode());
        put_u32(
            &mut out,
            IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET,
            self.apple_timing_id,
        );
        put_u32(
            &mut out,
            IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET + 4,
            self.timing_flags,
        );
        out[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET
            ..IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET + IO_DETAILED_TIMING_V2_SIZE]
            .copy_from_slice(&self.detailed.encode());
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_FB_DISPLAY_MODE_DESC_SIZE {
            return None;
        }
        Some(Self {
            info: IoDisplayModeInfo::decode(&src[0..IO_DISPLAY_MODE_INFO_SIZE])?,
            apple_timing_id: get_u32(src, IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET),
            timing_flags: get_u32(src, IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET + 4),
            detailed: IoDetailedTimingV2::decode(
                &src[IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET
                    ..IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET + IO_DETAILED_TIMING_V2_SIZE],
            )?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoHardwareCursorDescriptor {
    pub major_version: u16,
    pub minor_version: u16,
    pub height: u32,
    pub width: u32,
    pub bit_depth: u32,
    pub mask_bit_depth: u32,
    pub num_colors: u32,
    pub color_encodings_ptr: u64,
    pub flags: u32,
    pub supported_special_encodings: u32,
    pub special_encodings: [u32; 16],
}

impl Default for IoHardwareCursorDescriptor {
    fn default() -> Self {
        Self {
            major_version: 1,
            minor_version: 0,
            height: 64,
            width: 64,
            bit_depth: 32,
            mask_bit_depth: 0,
            num_colors: 0,
            color_encodings_ptr: 0,
            flags: 0,
            supported_special_encodings: 0,
            special_encodings: [0; 16],
        }
    }
}

impl IoHardwareCursorDescriptor {
    pub fn encode(&self) -> [u8; IO_HW_CURSOR_DESC_SIZE] {
        let mut out = [0u8; IO_HW_CURSOR_DESC_SIZE];
        put_u16(&mut out, 0, self.major_version);
        put_u16(&mut out, 2, self.minor_version);
        put_u32(&mut out, 4, self.height);
        put_u32(&mut out, 8, self.width);
        put_u32(&mut out, 12, self.bit_depth);
        put_u32(&mut out, 16, self.mask_bit_depth);
        put_u32(&mut out, 20, self.num_colors);
        put_u64(&mut out, 24, self.color_encodings_ptr);
        put_u32(&mut out, 32, self.flags);
        put_u32(&mut out, 36, self.supported_special_encodings);
        for (i, &enc) in self.special_encodings.iter().enumerate() {
            put_u32(&mut out, 40 + i * 4, enc);
        }
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_HW_CURSOR_DESC_SIZE {
            return None;
        }
        let mut special_encodings = [0u32; 16];
        for (i, slot) in special_encodings.iter_mut().enumerate() {
            *slot = get_u32(src, 40 + i * 4);
        }
        Some(Self {
            major_version: get_u16(src, 0),
            minor_version: get_u16(src, 2),
            height: get_u32(src, 4),
            width: get_u32(src, 8),
            bit_depth: get_u32(src, 12),
            mask_bit_depth: get_u32(src, 16),
            num_colors: get_u32(src, 20),
            color_encodings_ptr: get_u64(src, 24),
            flags: get_u32(src, 32),
            supported_special_encodings: get_u32(src, 36),
            special_encodings,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoGBounds {
    pub minx: i16,
    pub maxx: i16,
    pub miny: i16,
    pub maxy: i16,
}

impl IoGBounds {
    pub fn encode(&self) -> [u8; IO_GBOUNDS_SIZE] {
        let mut out = [0u8; IO_GBOUNDS_SIZE];
        put_i16(&mut out, 0, self.minx);
        put_i16(&mut out, 2, self.maxx);
        put_i16(&mut out, 4, self.miny);
        put_i16(&mut out, 6, self.maxy);
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_GBOUNDS_SIZE {
            return None;
        }
        Some(Self {
            minx: get_i16(src, 0),
            maxx: get_i16(src, 2),
            miny: get_i16(src, 4),
            maxy: get_i16(src, 6),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoColorEntry {
    pub index: u16,
    pub red: u16,
    pub green: u16,
    pub blue: u16,
}

impl IoColorEntry {
    pub fn encode(&self) -> [u8; IO_COLOR_ENTRY_SIZE] {
        let mut out = [0u8; IO_COLOR_ENTRY_SIZE];
        put_u16(&mut out, 0, self.index);
        put_u16(&mut out, 2, self.red);
        put_u16(&mut out, 4, self.green);
        put_u16(&mut out, 6, self.blue);
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_COLOR_ENTRY_SIZE {
            return None;
        }
        Some(Self {
            index: get_u16(src, 0),
            red: get_u16(src, 2),
            green: get_u16(src, 4),
            blue: get_u16(src, 6),
        })
    }
}

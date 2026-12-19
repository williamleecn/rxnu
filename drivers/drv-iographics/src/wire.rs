#![forbid(unsafe_code)]

//! Pure zero-`unsafe` little-endian macOS 15.2 `IOGraphicsFamily` wire codecs
//! (`IODisplayModeInformation`, `IOPixelInformation`, `IODetailedTimingInformationV2`,
//! `IOFBDisplayModeDescription`, `IOHardwareCursorDescriptor`, `IOGBounds`, `IOColorEntry`).

#[path = "wire_p63.rs"]
mod wire_p63;
pub use self::wire_p63::*;

use crate::consts::*;
pub use crate::shmem_wire::*;

#[inline]
fn put_u16(dst: &mut [u8], off: usize, v: u16) {
    dst[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_u16(src: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([src[off], src[off + 1]])
}

#[inline]
fn get_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn get_u64(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDisplayModeInfo {
    pub nominal_width: u32,
    pub nominal_height: u32,
    /// 16.16 fixed-point vertical refresh rate in Hz (e.g. `60 << 16`).
    pub refresh_rate: u32,
    pub max_depth_index: u32,
    pub flags: u32,
    pub image_width: u16,
    pub image_height: u16,
    pub reserved: [u32; 3],
}

impl IoDisplayModeInfo {
    pub fn encode(&self) -> [u8; IO_DISPLAY_MODE_INFO_SIZE] {
        let mut out = [0u8; IO_DISPLAY_MODE_INFO_SIZE];
        put_u32(&mut out, 0, self.nominal_width);
        put_u32(&mut out, 4, self.nominal_height);
        put_u32(&mut out, 8, self.refresh_rate);
        put_u32(&mut out, 12, self.max_depth_index);
        put_u32(&mut out, 16, self.flags);
        put_u16(&mut out, 20, self.image_width);
        put_u16(&mut out, 22, self.image_height);
        put_u32(&mut out, 24, self.reserved[0]);
        put_u32(&mut out, 28, self.reserved[1]);
        put_u32(&mut out, 32, self.reserved[2]);
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_DISPLAY_MODE_INFO_SIZE {
            return None;
        }
        Some(Self {
            nominal_width: get_u32(src, 0),
            nominal_height: get_u32(src, 4),
            refresh_rate: get_u32(src, 8),
            max_depth_index: get_u32(src, 12),
            flags: get_u32(src, 16),
            image_width: get_u16(src, 20),
            image_height: get_u16(src, 22),
            reserved: [get_u32(src, 24), get_u32(src, 28), get_u32(src, 32)],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoPixelInformation {
    pub bytes_per_row: u32,
    pub bytes_per_plane: u32,
    pub bits_per_pixel: u32,
    pub pixel_type: u32,
    pub component_count: u32,
    pub bits_per_component: u32,
    pub component_masks: [u32; 16],
    pub pixel_format: [u8; IO_PIXEL_INFORMATION_FORMAT_LEN],
    pub flags: u32,
    pub active_width: u32,
    pub active_height: u32,
    pub reserved: [u32; 2],
}

impl IoPixelInformation {
    pub fn direct_32bpp(width: u32, height: u32, bytes_per_row: u32) -> Self {
        let mut masks = [0u32; 16];
        masks[0] = 0x00FF_0000;
        masks[1] = 0x0000_FF00;
        masks[2] = 0x0000_00FF;
        let mut fmt = [0u8; IO_PIXEL_INFORMATION_FORMAT_LEN];
        let src = IO_32BPP_DIRECT_PIXELS.as_bytes();
        fmt[..src.len()].copy_from_slice(src);
        Self {
            bytes_per_row,
            bytes_per_plane: 0,
            bits_per_pixel: 32,
            pixel_type: K_IO_RGB_DIRECT_PIXELS,
            component_count: 3,
            bits_per_component: 8,
            component_masks: masks,
            pixel_format: fmt,
            flags: 0,
            active_width: width,
            active_height: height,
            reserved: [0; 2],
        }
    }

    pub fn encode(&self) -> [u8; IO_PIXEL_INFORMATION_SIZE] {
        let mut out = [0u8; IO_PIXEL_INFORMATION_SIZE];
        put_u32(&mut out, 0, self.bytes_per_row);
        put_u32(&mut out, 4, self.bytes_per_plane);
        put_u32(&mut out, 8, self.bits_per_pixel);
        put_u32(&mut out, 12, self.pixel_type);
        put_u32(&mut out, 16, self.component_count);
        put_u32(&mut out, 20, self.bits_per_component);
        for (i, &m) in self.component_masks.iter().enumerate() {
            put_u32(&mut out, 24 + i * 4, m);
        }
        out[IO_PIXEL_INFORMATION_FORMAT_OFFSET
            ..IO_PIXEL_INFORMATION_FORMAT_OFFSET + IO_PIXEL_INFORMATION_FORMAT_LEN]
            .copy_from_slice(&self.pixel_format);
        put_u32(&mut out, 152, self.flags);
        put_u32(&mut out, 156, self.active_width);
        put_u32(&mut out, 160, self.active_height);
        put_u32(&mut out, 164, self.reserved[0]);
        put_u32(&mut out, 168, self.reserved[1]);
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_PIXEL_INFORMATION_SIZE {
            return None;
        }
        let mut masks = [0u32; 16];
        for (i, slot) in masks.iter_mut().enumerate() {
            *slot = get_u32(src, 24 + i * 4);
        }
        let mut fmt = [0u8; IO_PIXEL_INFORMATION_FORMAT_LEN];
        fmt.copy_from_slice(
            &src[IO_PIXEL_INFORMATION_FORMAT_OFFSET
                ..IO_PIXEL_INFORMATION_FORMAT_OFFSET + IO_PIXEL_INFORMATION_FORMAT_LEN],
        );
        Some(Self {
            bytes_per_row: get_u32(src, 0),
            bytes_per_plane: get_u32(src, 4),
            bits_per_pixel: get_u32(src, 8),
            pixel_type: get_u32(src, 12),
            component_count: get_u32(src, 16),
            bits_per_component: get_u32(src, 20),
            component_masks: masks,
            pixel_format: fmt,
            flags: get_u32(src, 152),
            active_width: get_u32(src, 156),
            active_height: get_u32(src, 160),
            reserved: [get_u32(src, 164), get_u32(src, 168)],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoDetailedTimingV2 {
    pub reserved_a: [u32; 3],
    pub horizontal_scaled_inset: u32,
    pub vertical_scaled_inset: u32,
    pub scaler_flags: u32,
    pub horizontal_scaled: u32,
    pub vertical_scaled: u32,
    pub signal_config: u32,
    pub signal_levels: u32,
    pub pixel_clock: u64,
    pub min_pixel_clock: u64,
    pub max_pixel_clock: u64,
    pub horizontal_active: u32,
    pub horizontal_blanking: u32,
    pub horizontal_sync_offset: u32,
    pub horizontal_sync_pulse_width: u32,
    pub vertical_active: u32,
    pub vertical_blanking: u32,
    pub vertical_sync_offset: u32,
    pub vertical_sync_pulse_width: u32,
    pub horizontal_border_left: u32,
    pub horizontal_border_right: u32,
    pub vertical_border_top: u32,
    pub vertical_border_bottom: u32,
    pub horizontal_sync_config: u32,
    pub horizontal_sync_level: u32,
    pub vertical_sync_config: u32,
    pub vertical_sync_level: u32,
    pub num_links: u32,
    pub vertical_blanking_extension: u32,
    pub reserved_b: [u32; 6],
}

impl IoDetailedTimingV2 {
    pub fn encode(&self) -> [u8; IO_DETAILED_TIMING_V2_SIZE] {
        let mut out = [0u8; IO_DETAILED_TIMING_V2_SIZE];
        put_u32(&mut out, 0, self.reserved_a[0]);
        put_u32(&mut out, 4, self.reserved_a[1]);
        put_u32(&mut out, 8, self.reserved_a[2]);
        put_u32(&mut out, 12, self.horizontal_scaled_inset);
        put_u32(&mut out, 16, self.vertical_scaled_inset);
        put_u32(&mut out, 20, self.scaler_flags);
        put_u32(&mut out, 24, self.horizontal_scaled);
        put_u32(&mut out, 28, self.vertical_scaled);
        put_u32(&mut out, 32, self.signal_config);
        put_u32(&mut out, 36, self.signal_levels);
        put_u64(
            &mut out,
            IO_DETAILED_TIMING_PIXEL_CLOCK_OFFSET,
            self.pixel_clock,
        );
        put_u64(&mut out, 48, self.min_pixel_clock);
        put_u64(&mut out, 56, self.max_pixel_clock);
        put_u32(&mut out, 64, self.horizontal_active);
        put_u32(&mut out, 68, self.horizontal_blanking);
        put_u32(&mut out, 72, self.horizontal_sync_offset);
        put_u32(&mut out, 76, self.horizontal_sync_pulse_width);
        put_u32(&mut out, 80, self.vertical_active);
        put_u32(&mut out, 84, self.vertical_blanking);
        put_u32(&mut out, 88, self.vertical_sync_offset);
        put_u32(&mut out, 92, self.vertical_sync_pulse_width);
        put_u32(&mut out, 96, self.horizontal_border_left);
        put_u32(&mut out, 100, self.horizontal_border_right);
        put_u32(&mut out, 104, self.vertical_border_top);
        put_u32(&mut out, 108, self.vertical_border_bottom);
        put_u32(&mut out, 112, self.horizontal_sync_config);
        put_u32(&mut out, 116, self.horizontal_sync_level);
        put_u32(&mut out, 120, self.vertical_sync_config);
        put_u32(&mut out, 124, self.vertical_sync_level);
        put_u32(&mut out, 128, self.num_links);
        put_u32(&mut out, 132, self.vertical_blanking_extension);
        for (i, &r) in self.reserved_b.iter().enumerate() {
            put_u32(&mut out, 136 + i * 4, r);
        }
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < IO_DETAILED_TIMING_V2_SIZE {
            return None;
        }
        let mut reserved_b = [0u32; 6];
        for (i, slot) in reserved_b.iter_mut().enumerate() {
            *slot = get_u32(src, 136 + i * 4);
        }
        Some(Self {
            reserved_a: [get_u32(src, 0), get_u32(src, 4), get_u32(src, 8)],
            horizontal_scaled_inset: get_u32(src, 12),
            vertical_scaled_inset: get_u32(src, 16),
            scaler_flags: get_u32(src, 20),
            horizontal_scaled: get_u32(src, 24),
            vertical_scaled: get_u32(src, 28),
            signal_config: get_u32(src, 32),
            signal_levels: get_u32(src, 36),
            pixel_clock: get_u64(src, IO_DETAILED_TIMING_PIXEL_CLOCK_OFFSET),
            min_pixel_clock: get_u64(src, 48),
            max_pixel_clock: get_u64(src, 56),
            horizontal_active: get_u32(src, 64),
            horizontal_blanking: get_u32(src, 68),
            horizontal_sync_offset: get_u32(src, 72),
            horizontal_sync_pulse_width: get_u32(src, 76),
            vertical_active: get_u32(src, 80),
            vertical_blanking: get_u32(src, 84),
            vertical_sync_offset: get_u32(src, 88),
            vertical_sync_pulse_width: get_u32(src, 92),
            horizontal_border_left: get_u32(src, 96),
            horizontal_border_right: get_u32(src, 100),
            vertical_border_top: get_u32(src, 104),
            vertical_border_bottom: get_u32(src, 108),
            horizontal_sync_config: get_u32(src, 112),
            horizontal_sync_level: get_u32(src, 116),
            vertical_sync_config: get_u32(src, 120),
            vertical_sync_level: get_u32(src, 124),
            num_links: get_u32(src, 128),
            vertical_blanking_extension: get_u32(src, 132),
            reserved_b,
        })
    }
}

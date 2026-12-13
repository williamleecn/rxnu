//! Pure zero-`unsafe` little-endian macOS 15.2 graphics wire codecs and shared physical page buffer.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};

use crate::consts::*;

static NEXT_SYNTHETIC_PA: AtomicU64 = AtomicU64::new(SYNTHETIC_SHMEM_PA_BASE);

/// Page-backed shared memory buffer supporting both bare-metal physical RAM frames
/// (`PhysFrame` mirrored via `IoMem::from_phys_range`) and host unit tests (shadow `Vec<u8>`
/// with deterministic page-aligned synthetic physical addresses when `FRAME_ALLOCATOR` is inactive).
pub struct SharedPageBuffer {
    frames: Vec<PhysFrame>,
    synthetic_phys: Vec<u64>,
    shadow: Vec<u8>,
}

impl SharedPageBuffer {
    /// Allocates `page_count` (clamped to `>= 1`) zeroed 4 KiB pages.
    pub fn new(page_count: usize) -> Self {
        let count = page_count.max(1);
        let mut buf = Self {
            frames: Vec::new(),
            synthetic_phys: Vec::new(),
            shadow: Vec::new(),
        };
        buf.append_pages(count);
        buf
    }

    /// Grows the buffer in place if it currently has fewer than `page_count` pages,
    /// preserving all existing page physical addresses and contents.
    pub fn ensure_pages(&mut self, page_count: usize) {
        let cur_pages = self.shadow.len() / PAGE_SIZE;
        if page_count > cur_pages {
            self.append_pages(page_count - cur_pages);
        }
    }

    fn append_pages(&mut self, add_pages: usize) {
        if add_pages == 0 {
            return;
        }
        let use_real_frames = self.synthetic_phys.is_empty();
        if use_real_frames {
            let mut newly_alloc = Vec::with_capacity(add_pages);
            let mut all_ok = true;
            for _ in 0..add_pages {
                if let Ok(frame) = alloc_frame() {
                    newly_alloc.push(frame);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                self.frames.extend(newly_alloc);
                self.shadow.resize(self.shadow.len() + add_pages * PAGE_SIZE, 0);
                return;
            }
            // Fall back cleanly if FRAME_ALLOCATOR is unavailable (host unit tests).
            let existing = self.frames.len();
            self.frames.clear();
            for _ in 0..existing {
                let pa = NEXT_SYNTHETIC_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
                self.synthetic_phys.push(pa);
            }
        }
        for _ in 0..add_pages {
            let pa = NEXT_SYNTHETIC_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
            self.synthetic_phys.push(pa);
        }
        self.shadow.resize(self.shadow.len() + add_pages * PAGE_SIZE, 0);
    }

    /// Returns the ordered list of 4 KiB-aligned physical page addresses backing this buffer.
    pub fn phys_frames(&self) -> Vec<u64> {
        if !self.frames.is_empty() {
            self.frames.iter().map(PhysFrame::phys_addr).collect()
        } else {
            self.synthetic_phys.clone()
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.shadow.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.shadow.is_empty()
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.shadow
    }

    /// Mirrors a byte slice already written into `self.shadow[offset..offset + data.len()]`
    /// out to the backing `PhysFrame` pages via `IoMem::from_phys_range`.
    fn mirror_to_phys(&self, offset: usize, data: &[u8]) {
        if self.frames.is_empty() || data.is_empty() {
            return;
        }
        let mut written = 0usize;
        while written < data.len() {
            let abs = offset + written;
            let page_idx = abs / PAGE_SIZE;
            let in_page = abs % PAGE_SIZE;
            let chunk = (PAGE_SIZE - in_page).min(data.len() - written);
            if let Some(frame) = self.frames.get(page_idx) {
                if let Ok(io) = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE) {
                    let slice = &data[written..written + chunk];
                    let mut i = 0usize;
                    while i < slice.len() {
                        let p_off = in_page + i;
                        if (p_off & 3) == 0 && i + 4 <= slice.len() {
                            let w = u32::from_le_bytes([
                                slice[i],
                                slice[i + 1],
                                slice[i + 2],
                                slice[i + 3],
                            ]);
                            let _ = io.write_u32(p_off, w);
                            i += 4;
                        } else {
                            let _ = io.write_u8(p_off, slice[i]);
                            i += 1;
                        }
                    }
                }
            }
            written += chunk;
        }
    }

    /// Bounds-checked write into both the shadow buffer and physical backing pages.
    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) {
        let Some(end) = offset.checked_add(data.len()) else {
            return;
        };
        if end > self.shadow.len() {
            return;
        }
        self.shadow[offset..end].copy_from_slice(data);
        self.mirror_to_phys(offset, data);
    }

    #[inline]
    pub fn write_u8(&mut self, offset: usize, val: u8) {
        self.write_bytes(offset, &[val]);
    }

    #[inline]
    pub fn write_i8(&mut self, offset: usize, val: i8) {
        self.write_bytes(offset, &[val as u8]);
    }

    #[inline]
    pub fn write_u16(&mut self, offset: usize, val: u16) {
        self.write_bytes(offset, &val.to_le_bytes());
    }

    #[inline]
    pub fn write_i16(&mut self, offset: usize, val: i16) {
        self.write_bytes(offset, &val.to_le_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, offset: usize, val: u32) {
        self.write_bytes(offset, &val.to_le_bytes());
    }

    #[inline]
    pub fn write_i32(&mut self, offset: usize, val: i32) {
        self.write_bytes(offset, &val.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, offset: usize, val: u64) {
        self.write_bytes(offset, &val.to_le_bytes());
    }

    pub fn read_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        self.shadow.get(offset..end)
    }

    pub fn read_u8(&self, offset: usize) -> Option<u8> {
        self.shadow.get(offset).copied()
    }

    pub fn read_u16(&self, offset: usize) -> Option<u16> {
        let s = self.read_slice(offset, 2)?;
        Some(u16::from_le_bytes([s[0], s[1]]))
    }

    pub fn read_i16(&self, offset: usize) -> Option<i16> {
        let s = self.read_slice(offset, 2)?;
        Some(i16::from_le_bytes([s[0], s[1]]))
    }

    pub fn read_u32(&self, offset: usize) -> Option<u32> {
        let s = self.read_slice(offset, 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_i32(&self, offset: usize) -> Option<i32> {
        let s = self.read_slice(offset, 4)?;
        Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_u64(&self, offset: usize) -> Option<u64> {
        let s = self.read_slice(offset, 8)?;
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
}

#[inline]
fn put_u16(dst: &mut [u8], off: usize, v: u16) {
    dst[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_i16(dst: &mut [u8], off: usize, v: i16) {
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
fn get_i16(src: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([src[off], src[off + 1]])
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

// ============================================================================
// IODisplayModeInformation (36 bytes)
// ============================================================================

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

// ============================================================================
// IOPixelInformation (172 bytes)
// ============================================================================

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

// ============================================================================
// IODetailedTimingInformationV2 (160 bytes)
// ============================================================================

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
    /// Pixel clock in Hz at exact offset `+40` inside `IODetailedTimingInformationV2`
    /// (`+84` inside `IOFBDisplayModeDescription`).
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
        put_u64(&mut out, IO_DETAILED_TIMING_PIXEL_CLOCK_OFFSET, self.pixel_clock);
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

// ============================================================================
// IOFBDisplayModeDescription (204 bytes, #pragma pack(4))
// ============================================================================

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
        put_u32(&mut out, IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET, self.apple_timing_id);
        put_u32(&mut out, IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET + 4, self.timing_flags);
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

// ============================================================================
// IOHardwareCursorDescriptor (104 bytes)
// ============================================================================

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

// ============================================================================
// IOGBounds (8 bytes) & IOColorEntry (8 bytes)
// ============================================================================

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

// ============================================================================
// StdFBShmem_t Layout Helpers
// ============================================================================

/// Zero-`unsafe` accessor for macOS 15.2 `StdFBShmem_t` shared cursor / VBL memory.
pub struct StdFbShmemLayout;

impl StdFbShmemLayout {
    pub fn init(
        buf: &mut SharedPageBuffer,
        version: i32,
        struct_size: i32,
        bounds: IoGBounds,
        hw_cursor_capable: bool,
        max_w: u16,
        max_h: u16,
    ) {
        buf.write_i32(STD_FB_SHMEM_OFF_CURSOR_SEMA, 0);
        buf.write_i32(STD_FB_SHMEM_OFF_FRAME, 0);
        buf.write_i32(STD_FB_SHMEM_OFF_CURSOR_SHOW, 1);
        buf.write_i8(STD_FB_SHMEM_OFF_CURSOR_OBSCURED, 0);
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELD_FLAG, 0);
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELDED, 0);
        Self::set_screen_bounds(buf, bounds);
        buf.write_i32(STD_FB_SHMEM_OFF_VERSION, version);
        buf.write_i32(STD_FB_SHMEM_OFF_STRUCT_SIZE, struct_size);
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_CAPABLE, u8::from(hw_cursor_capable));
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_ACTIVE, 0);
        for slot in 0..STD_FB_SHMEM_CURSOR_META_SLOTS {
            Self::set_cursor_size(buf, slot, max_w, max_h);
            Self::set_hot_spot(buf, slot, 0, 0);
        }
    }

    pub fn set_cursor_sema(buf: &mut SharedPageBuffer, val: i32) {
        buf.write_i32(STD_FB_SHMEM_OFF_CURSOR_SEMA, val);
    }

    pub fn set_frame(buf: &mut SharedPageBuffer, frame: i32) {
        buf.write_i32(STD_FB_SHMEM_OFF_FRAME, frame);
    }

    pub fn set_cursor_show(buf: &mut SharedPageBuffer, show: i32) {
        buf.write_i32(STD_FB_SHMEM_OFF_CURSOR_SHOW, show);
    }

    pub fn set_cursor_obscured(buf: &mut SharedPageBuffer, obscured: i8) {
        buf.write_i8(STD_FB_SHMEM_OFF_CURSOR_OBSCURED, obscured);
    }

    pub fn set_shield_flag(buf: &mut SharedPageBuffer, shield_flag: i8) {
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELD_FLAG, shield_flag);
    }

    pub fn set_shielded(buf: &mut SharedPageBuffer, shielded: i8) {
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELDED, shielded);
    }

    pub fn set_cursor_loc(buf: &mut SharedPageBuffer, x: i16, y: i16) {
        buf.write_i16(STD_FB_SHMEM_OFF_CURSOR_LOC, x);
        buf.write_i16(STD_FB_SHMEM_OFF_CURSOR_LOC + 2, y);
    }

    pub fn set_screen_bounds(buf: &mut SharedPageBuffer, bounds: IoGBounds) {
        buf.write_bytes(STD_FB_SHMEM_OFF_SCREEN_BOUNDS, &bounds.encode());
    }

    pub fn screen_bounds(buf: &SharedPageBuffer) -> Option<IoGBounds> {
        IoGBounds::decode(buf.read_slice(STD_FB_SHMEM_OFF_SCREEN_BOUNDS, IO_GBOUNDS_SIZE)?)
    }

    pub fn set_vbl(buf: &mut SharedPageBuffer, vbl_time: u64, vbl_delta: u64, vbl_count: u32) {
        buf.write_u64(STD_FB_SHMEM_OFF_VBL_TIME, vbl_time);
        buf.write_u64(STD_FB_SHMEM_OFF_VBL_DELTA, vbl_delta);
        buf.write_u32(STD_FB_SHMEM_OFF_VBL_COUNT, vbl_count);
    }

    pub fn vbl_info(buf: &SharedPageBuffer) -> Option<(u64, u64, u32)> {
        Some((
            buf.read_u64(STD_FB_SHMEM_OFF_VBL_TIME)?,
            buf.read_u64(STD_FB_SHMEM_OFF_VBL_DELTA)?,
            buf.read_u32(STD_FB_SHMEM_OFF_VBL_COUNT)?,
        ))
    }

    pub fn set_hw_cursor_capable(buf: &mut SharedPageBuffer, capable: bool) {
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_CAPABLE, u8::from(capable));
    }

    pub fn set_hw_cursor_active(buf: &mut SharedPageBuffer, active: bool) {
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_ACTIVE, u8::from(active));
    }

    pub fn set_cursor_size(buf: &mut SharedPageBuffer, slot: usize, w: u16, h: u16) {
        if slot >= STD_FB_SHMEM_CURSOR_META_SLOTS {
            return;
        }
        let off = STD_FB_SHMEM_OFF_CURSOR_SIZE + slot * 4;
        buf.write_u16(off, w);
        buf.write_u16(off + 2, h);
    }

    pub fn cursor_size(buf: &SharedPageBuffer, slot: usize) -> Option<(u16, u16)> {
        if slot >= STD_FB_SHMEM_CURSOR_META_SLOTS {
            return None;
        }
        let off = STD_FB_SHMEM_OFF_CURSOR_SIZE + slot * 4;
        Some((buf.read_u16(off)?, buf.read_u16(off + 2)?))
    }

    pub fn set_hot_spot(buf: &mut SharedPageBuffer, slot: usize, x: i16, y: i16) {
        if slot >= STD_FB_SHMEM_CURSOR_META_SLOTS {
            return;
        }
        let off = STD_FB_SHMEM_OFF_HOT_SPOT + slot * 4;
        buf.write_i16(off, x);
        buf.write_i16(off + 2, y);
    }

    pub fn hot_spot(buf: &SharedPageBuffer, slot: usize) -> Option<(i16, i16)> {
        if slot >= STD_FB_SHMEM_CURSOR_META_SLOTS {
            return None;
        }
        let off = STD_FB_SHMEM_OFF_HOT_SPOT + slot * 4;
        Some((buf.read_i16(off)?, buf.read_i16(off + 2)?))
    }

    pub fn cursor_frame_offset(frame_idx: usize, frame_stride_bytes: usize) -> usize {
        STD_FB_SHMEM_CURSOR_OFFSET + frame_idx.saturating_mul(frame_stride_bytes)
    }

    pub fn read_cursor_frame(
        buf: &SharedPageBuffer,
        frame_idx: usize,
        frame_stride_bytes: usize,
        pixel_bytes: usize,
    ) -> Vec<u8> {
        let off = Self::cursor_frame_offset(frame_idx, frame_stride_bytes);
        if let Some(slice) = buf.read_slice(off, pixel_bytes) {
            slice.to_vec()
        } else {
            vec![0u8; pixel_bytes]
        }
    }
}

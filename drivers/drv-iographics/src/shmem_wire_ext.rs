#![forbid(unsafe_code)]

//! Darwin 64-bit `OSNotificationHeader64` Mach Notification Codec & `StdFBShmem_t` Layout Helpers.

use alloc::vec;
use alloc::vec::Vec;

use super::SharedPageBuffer;
use crate::consts::*;
use crate::wire::IoGBounds;

/// Encodes a Darwin 64-bit `OSNotificationHeader64` (`msgh_id = 53` `kOSNotificationMessageID`)
/// Mach message body: `size(u32) + type(u32) + reference([u64; 8], reference[0] = refcon) + content`.
pub fn encode_os_notification_header64(notify_type: u32, refcon: u64, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OS_NOTIFICATION_HEADER64_SIZE + content.len());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(&notify_type.to_le_bytes());
    out.extend_from_slice(&refcon.to_le_bytes());
    out.extend_from_slice(&[0u8; 56]); // reference[1..8] = 0
    out.extend_from_slice(content);
    out
}

/// Decodes an `OSNotificationHeader64` payload into `(content_size, notify_type, refcon, content)`.
pub fn decode_os_notification_header64(payload: &[u8]) -> Option<(u32, u32, u64, &[u8])> {
    if payload.len() < OS_NOTIFICATION_HEADER64_SIZE {
        return None;
    }
    let size = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let ntype = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let refcon = u64::from_le_bytes([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ]);
    Some((size, ntype, refcon, &payload[OS_NOTIFICATION_HEADER64_SIZE..]))
}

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
        buf.write_i8(STD_FB_SHMEM_OFF_CURSOR_SHOW, 1);
        buf.write_i8(STD_FB_SHMEM_OFF_CURSOR_OBSCURED, 0);
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELD_FLAG, 0);
        buf.write_i8(STD_FB_SHMEM_OFF_SHIELDED, 0);
        buf.write_bytes(STD_FB_SHMEM_OFF_OLD_CURSOR_RECT, &[0u8; IO_GBOUNDS_SIZE]);
        Self::set_screen_bounds(buf, bounds);
        buf.write_i32(STD_FB_SHMEM_OFF_VERSION, version);
        buf.write_i32(STD_FB_SHMEM_OFF_STRUCT_SIZE, struct_size);
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_CAPABLE, u8::from(hw_cursor_capable));
        buf.write_u8(STD_FB_SHMEM_OFF_HW_CURSOR_ACTIVE, 0);
        let _ = (max_w, max_h);
        for slot in 0..STD_FB_SHMEM_CURSOR_META_SLOTS {
            Self::set_cursor_size(buf, slot, 0, 0);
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
        let byte_val = show.clamp(i8::MIN as i32, i8::MAX as i32) as i8;
        buf.write_i8(STD_FB_SHMEM_OFF_CURSOR_SHOW, byte_val);
    }

    pub fn cursor_show(buf: &SharedPageBuffer) -> Option<i8> {
        buf.read_i8(STD_FB_SHMEM_OFF_CURSOR_SHOW)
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

    pub fn cursor_loc(buf: &SharedPageBuffer) -> Option<(i16, i16)> {
        Some((
            buf.read_i16(STD_FB_SHMEM_OFF_CURSOR_LOC)?,
            buf.read_i16(STD_FB_SHMEM_OFF_CURSOR_LOC + 2)?,
        ))
    }

    pub fn set_screen_bounds(buf: &mut SharedPageBuffer, bounds: IoGBounds) {
        buf.write_bytes(STD_FB_SHMEM_OFF_SCREEN_BOUNDS, &bounds.encode());
    }

    pub fn screen_bounds(buf: &SharedPageBuffer) -> Option<IoGBounds> {
        let mut bytes = [0u8; IO_GBOUNDS_SIZE];
        buf.read_bytes_into(STD_FB_SHMEM_OFF_SCREEN_BOUNDS, &mut bytes)
            .then(|| IoGBounds::decode(&bytes))
            .flatten()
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
        buf.read_bytes_vec(off, pixel_bytes)
            .unwrap_or_else(|| vec![0u8; pixel_bytes])
    }

    /// Computes a zero-allocation 64-bit FNV-1a checksum over `(w, h, hot_x, hot_y)` and
    /// `pixel_bytes` of cursor `frame_idx` in `buf`, returning a guaranteed non-zero hash.
    pub fn hash_cursor_frame_fnv1a(
        buf: &SharedPageBuffer,
        frame_idx: usize,
        frame_stride_bytes: usize,
        w: u32,
        h: u32,
        hot_x: i16,
        hot_y: i16,
        pixel_bytes: usize,
    ) -> u64 {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut hash = FNV_OFFSET;
        let mut header = [0u8; 12];
        header[0..4].copy_from_slice(&w.to_le_bytes());
        header[4..8].copy_from_slice(&h.to_le_bytes());
        header[8..10].copy_from_slice(&hot_x.to_le_bytes());
        header[10..12].copy_from_slice(&hot_y.to_le_bytes());
        for &b in &header {
            hash ^= b as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        let base_off = Self::cursor_frame_offset(frame_idx, frame_stride_bytes);
        let mut chunk = [0u8; 256];
        let mut done = 0usize;
        while done < pixel_bytes {
            let n = (pixel_bytes - done).min(chunk.len());
            if !buf.read_bytes_into(base_off + done, &mut chunk[..n]) {
                chunk[..n].fill(0);
            }
            for &b in &chunk[..n] {
                hash ^= b as u64;
                hash = hash.wrapping_mul(FNV_PRIME);
            }
            done += n;
        }
        if hash == 0 { 1 } else { hash }
    }
}

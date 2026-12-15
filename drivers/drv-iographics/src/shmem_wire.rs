//! Coherent physical-frame shared memory buffer (`SharedPageBuffer`), Darwin 64-bit
//! `OSNotificationHeader64` Mach notification codec, and `StdFBShmem_t` layout helpers.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE;
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, KERNEL_PMAP, PAGE_SIZE};

use crate::consts::*;
use crate::wire::IoGBounds;

static NEXT_SYNTHETIC_PA: AtomicU64 = AtomicU64::new(SYNTHETIC_SHMEM_PA_BASE);

/// Page-backed shared memory buffer supporting both bare-metal physical RAM frames
/// (`PhysFrame` accessed directly through `PHYS_DIRECT_MAP_BASE` via `KERNEL_PMAP`) and
/// host unit tests (shadow `Vec<u8>` with deterministic page-aligned synthetic physical
/// addresses when `FRAME_ALLOCATOR` / `KERNEL_PMAP` is inactive).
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
                let zero_page = [0u8; PAGE_SIZE];
                for frame in &newly_alloc {
                    let kva = PHYS_DIRECT_MAP_BASE + frame.phys_addr();
                    let _ = KERNEL_PMAP.copy_to_mapped_vaddr(kva, &zero_page);
                }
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
    pub fn has_hardware_frames(&self) -> bool {
        !self.frames.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.shadow.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.shadow.is_empty()
    }

    /// Returns a shadow slice reference; prefer `snapshot_vec()` or `read_bytes_vec()` when
    /// reading data that Ring 3 `WindowServer` may have mutated directly through `UserPmap` PTEs.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.shadow
    }

    /// Copies `dst.len()` bytes starting at `offset` directly from the backing physical RAM frames
    /// (`PHYS_DIRECT_MAP_BASE + frame.phys_addr()` via `KERNEL_PMAP.copy_from_mapped_vaddr`)
    /// whenever `!self.frames.is_empty()`, returning `true` if physical read succeeded.
    fn read_from_phys(&self, offset: usize, dst: &mut [u8]) -> bool {
        if self.frames.is_empty() {
            return false;
        }
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.shadow.len() {
            return false;
        }
        if dst.is_empty() {
            return true;
        }
        let mut copied = 0usize;
        while copied < dst.len() {
            let abs = offset + copied;
            let page_idx = abs / PAGE_SIZE;
            let in_page = abs % PAGE_SIZE;
            let chunk = (PAGE_SIZE - in_page).min(dst.len() - copied);
            let Some(frame) = self.frames.get(page_idx) else {
                return false;
            };
            let kva = PHYS_DIRECT_MAP_BASE + frame.phys_addr() + (in_page as u64);
            if KERNEL_PMAP
                .copy_from_mapped_vaddr(kva, &mut dst[copied..copied + chunk])
                .is_err()
            {
                if let Ok(io) = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE) {
                    for i in 0..chunk {
                        let Ok(b) = io.read_u8(in_page + i) else {
                            return false;
                        };
                        dst[copied + i] = b;
                    }
                } else {
                    return false;
                }
            }
            copied += chunk;
        }
        true
    }

    /// Mirrors `data` out to the backing `PhysFrame` pages via `KERNEL_PMAP.copy_to_mapped_vaddr`
    /// (`PHYS_DIRECT_MAP_BASE + frame.phys_addr()`), falling back to `IoMem::from_phys_range`.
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
                let slice = &data[written..written + chunk];
                let kva = PHYS_DIRECT_MAP_BASE + frame.phys_addr() + (in_page as u64);
                if KERNEL_PMAP.copy_to_mapped_vaddr(kva, slice).is_err() {
                    if let Ok(io) = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE) {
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

    /// Coherent byte-range read: reads directly from physical frames (`PHYS_DIRECT_MAP_BASE`)
    /// whenever `!self.frames.is_empty()`, falling back to `self.shadow` in host unit tests.
    pub fn read_bytes_vec(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.shadow.len() {
            return None;
        }
        let mut out = vec![0u8; len];
        if !self.read_from_phys(offset, &mut out) {
            out.copy_from_slice(&self.shadow[offset..end]);
        }
        Some(out)
    }

    /// Returns a full coherent snapshot of the entire shared buffer from physical frames (or shadow).
    pub fn snapshot_vec(&self) -> Vec<u8> {
        self.read_bytes_vec(0, self.shadow.len()).unwrap_or_default()
    }

    pub fn read_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        self.shadow.get(offset..end)
    }

    pub fn read_u8(&self, offset: usize) -> Option<u8> {
        if offset >= self.shadow.len() {
            return None;
        }
        let mut b = [0u8; 1];
        if self.read_from_phys(offset, &mut b) {
            Some(b[0])
        } else {
            self.shadow.get(offset).copied()
        }
    }

    pub fn read_i8(&self, offset: usize) -> Option<i8> {
        self.read_u8(offset).map(|b| b as i8)
    }

    pub fn read_u16(&self, offset: usize) -> Option<u16> {
        let end = offset.checked_add(2)?;
        if end > self.shadow.len() {
            return None;
        }
        let mut b = [0u8; 2];
        if !self.read_from_phys(offset, &mut b) {
            b.copy_from_slice(&self.shadow[offset..end]);
        }
        Some(u16::from_le_bytes(b))
    }

    pub fn read_i16(&self, offset: usize) -> Option<i16> {
        self.read_u16(offset).map(|v| v as i16)
    }

    pub fn read_u32(&self, offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        if end > self.shadow.len() {
            return None;
        }
        let mut b = [0u8; 4];
        if !self.read_from_phys(offset, &mut b) {
            b.copy_from_slice(&self.shadow[offset..end]);
        }
        Some(u32::from_le_bytes(b))
    }

    pub fn read_i32(&self, offset: usize) -> Option<i32> {
        self.read_u32(offset).map(|v| v as i32)
    }

    pub fn read_u64(&self, offset: usize) -> Option<u64> {
        let end = offset.checked_add(8)?;
        if end > self.shadow.len() {
            return None;
        }
        let mut b = [0u8; 8];
        if !self.read_from_phys(offset, &mut b) {
            b.copy_from_slice(&self.shadow[offset..end]);
        }
        Some(u64::from_le_bytes(b))
    }
}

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
        let bytes = buf.read_bytes_vec(STD_FB_SHMEM_OFF_SCREEN_BOUNDS, IO_GBOUNDS_SIZE)?;
        IoGBounds::decode(&bytes)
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
}

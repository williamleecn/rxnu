#![forbid(unsafe_code)]

//! Coherent physical-frame shared memory buffer (`SharedPageBuffer`), Darwin 64-bit
//! `OSNotificationHeader64` Mach notification codec, and `StdFBShmem_t` layout helpers.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, copy_from_phys, copy_to_phys, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::IpcPort;

use crate::consts::SYNTHETIC_SHMEM_PA_BASE;

#[path = "shmem_wire_ext.rs"]
mod shmem_wire_ext;
pub use shmem_wire_ext::{
    decode_os_notification_header64, encode_os_notification_header64, StdFbShmemLayout,
};

static NEXT_SYNTHETIC_PA: AtomicU64 = AtomicU64::new(SYNTHETIC_SHMEM_PA_BASE);

static HAS_IOGRAPHICS_PORT_WAKE_HOOK: AtomicBool = AtomicBool::new(false);
static IOGRAPHICS_PORT_WAKE_HOOK: IrqRwLock<Option<fn(&Arc<IpcPort>)>> = IrqRwLock::new(None);

/// Registers the shared kernel thread-wakeup callback invoked whenever an `IOHIDSystem` or
/// `IOFramebuffer` VBlank notification Mach message is enqueued onto a listener `IpcPort`.
pub fn set_iographics_port_wake_hook(hook: fn(&Arc<IpcPort>)) {
    let mut guard = IOGRAPHICS_PORT_WAKE_HOOK.write();
    *guard = Some(hook);
    HAS_IOGRAPHICS_PORT_WAKE_HOOK.store(true, Ordering::Release);
}

/// Wakes any threads sleeping on `port` via the registered IOGraphics/HID port-wake callback.
#[inline]
pub fn wake_iographics_notification_port(port: &Arc<IpcPort>) {
    if !HAS_IOGRAPHICS_PORT_WAKE_HOOK.load(Ordering::Acquire) {
        return;
    }
    let hook_opt = *IOGRAPHICS_PORT_WAKE_HOOK.read();
    if let Some(cb) = hook_opt {
        cb(port);
    }
}

#[inline]
fn phys_frame_in_direct_map(frame_pa: u64) -> bool {
    let mut probe = [0u8; 1];
    copy_from_phys(frame_pa.saturating_add((PAGE_SIZE - 1) as u64), &mut probe).is_ok()
}

/// Page-backed shared memory buffer supporting both bare-metal physical RAM frames
/// (`PhysFrame` accessed directly via `rxnu_hal::mm::{copy_from_phys, copy_to_phys}` with zero
/// heap shadow allocation when the kernel direct physical map is active) and host unit tests
/// (shadow `Vec<u8>` with deterministic page-aligned synthetic physical addresses).
pub struct SharedPageBuffer {
    frames: Vec<PhysFrame>,
    synthetic_phys: Vec<u64>,
    shadow: Vec<u8>,
    byte_len: usize,
    zero_shadow_hw: bool,
}

impl SharedPageBuffer {
    /// Allocates `page_count` (clamped to `>= 1`) zeroed 4 KiB pages.
    pub fn new(page_count: usize) -> Self {
        let count = page_count.max(1);
        let mut buf = Self {
            frames: Vec::new(),
            synthetic_phys: Vec::new(),
            shadow: Vec::new(),
            byte_len: 0,
            zero_shadow_hw: false,
        };
        buf.append_pages(count);
        buf
    }

    #[inline]
    fn is_zero_shadow_hw(&self) -> bool {
        self.zero_shadow_hw
    }

    /// Grows the buffer in place if it currently has fewer than `page_count` pages,
    /// preserving all existing page physical addresses and contents.
    pub fn ensure_pages(&mut self, page_count: usize) {
        let cur_pages = self.byte_len / PAGE_SIZE;
        if page_count > cur_pages {
            self.append_pages(page_count - cur_pages);
        }
    }

    fn append_pages(&mut self, add_pages: usize) {
        if add_pages == 0 {
            return;
        }
        let add_bytes = add_pages.saturating_mul(PAGE_SIZE);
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
                let direct_ok = newly_alloc
                    .iter()
                    .all(|f| phys_frame_in_direct_map(f.phys_addr()));
                let prev_len = self.byte_len;
                self.byte_len = prev_len.saturating_add(add_bytes);
                if direct_ok && (prev_len == 0 || self.zero_shadow_hw) {
                    // `alloc_frame()` already zeroes every physical frame; when covered by the
                    // active kernel direct map, skip any redundant zero-fill loop and keep
                    // `self.shadow` empty (`0` bytes on the kernel heap).
                    self.frames.extend(newly_alloc);
                    self.zero_shadow_hw = true;
                    return;
                }
                if self.zero_shadow_hw && self.shadow.len() < prev_len {
                    let mut materialized = vec![0u8; prev_len];
                    let _ = self.read_from_phys(0, &mut materialized);
                    self.shadow = materialized;
                }
                self.zero_shadow_hw = false;
                self.frames.extend(newly_alloc);
                self.shadow.resize(self.byte_len, 0);
                return;
            }
            // Fall back cleanly if `FRAME_ALLOCATOR` is unavailable or exhausted (host unit tests).
            let existing = self.frames.len();
            if existing > 0 && self.shadow.len() < self.byte_len {
                let mut materialized = vec![0u8; self.byte_len];
                let _ = self.read_from_phys(0, &mut materialized);
                self.shadow = materialized;
            }
            self.zero_shadow_hw = false;
            self.frames.clear();
            for _ in 0..existing {
                let pa = NEXT_SYNTHETIC_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
                self.synthetic_phys.push(pa);
            }
        }
        self.zero_shadow_hw = false;
        for _ in 0..add_pages {
            let pa = NEXT_SYNTHETIC_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
            self.synthetic_phys.push(pa);
        }
        self.byte_len = self.byte_len.saturating_add(add_bytes);
        self.shadow.resize(self.byte_len, 0);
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
        self.byte_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Returns a shadow slice reference in host unit tests (`direct_map_limit == 0`).
    /// Prefer `read_bytes_into()`, `read_bytes_vec()`, or `snapshot_vec()` for hardware-coherent reads.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.shadow
    }

    /// Copies `dst.len()` bytes starting at `offset` directly from the backing physical RAM frames
    /// via `rxnu_hal::mm::copy_from_phys` whenever `!self.frames.is_empty()`.
    fn read_from_phys(&self, offset: usize, dst: &mut [u8]) -> bool {
        if self.frames.is_empty() {
            return false;
        }
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.byte_len {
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
            let pa = frame.phys_addr() + (in_page as u64);
            let dst_chunk = &mut dst[copied..copied + chunk];
            if copy_from_phys(pa, dst_chunk).is_err() {
                if let Ok(io) = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE) {
                    for (i, slot) in dst_chunk.iter_mut().enumerate() {
                        let Ok(b) = io.read_u8(in_page + i) else {
                            return false;
                        };
                        *slot = b;
                    }
                } else {
                    return false;
                }
            }
            copied += chunk;
        }
        true
    }

    /// Writes `data` directly to the backing `PhysFrame` pages via `rxnu_hal::mm::copy_to_phys`.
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
                let pa = frame.phys_addr() + (in_page as u64);
                if copy_to_phys(pa, slice).is_err() {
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

    /// Bounds-checked write into physical backing pages (and host shadow buffer when active).
    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) {
        let Some(end) = offset.checked_add(data.len()) else {
            return;
        };
        if end > self.byte_len {
            return;
        }
        if !self.is_zero_shadow_hw() && end <= self.shadow.len() {
            self.shadow[offset..end].copy_from_slice(data);
        }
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

    /// Zero-allocation coherent byte-range read into caller-supplied `dst`.
    pub fn read_bytes_into(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.byte_len {
            return false;
        }
        if dst.is_empty() {
            return true;
        }
        if self.read_from_phys(offset, dst) {
            return true;
        }
        if let Some(src) = self.shadow.get(offset..end) {
            dst.copy_from_slice(src);
            true
        } else {
            false
        }
    }

    /// Coherent byte-range read returning a freshly allocated `Vec<u8>`.
    pub fn read_bytes_vec(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let end = offset.checked_add(len)?;
        if end > self.byte_len {
            return None;
        }
        let mut out = vec![0u8; len];
        if self.read_bytes_into(offset, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    /// Returns a full coherent snapshot of the entire shared buffer from physical frames (or shadow).
    pub fn snapshot_vec(&self) -> Vec<u8> {
        self.read_bytes_vec(0, self.byte_len).unwrap_or_default()
    }

    pub fn read_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        self.shadow.get(offset..end)
    }

    pub fn read_u8(&self, offset: usize) -> Option<u8> {
        let mut b = [0u8; 1];
        self.read_bytes_into(offset, &mut b).then_some(b[0])
    }

    pub fn read_i8(&self, offset: usize) -> Option<i8> {
        self.read_u8(offset).map(|b| b as i8)
    }

    pub fn read_u16(&self, offset: usize) -> Option<u16> {
        let mut b = [0u8; 2];
        self.read_bytes_into(offset, &mut b)
            .then_some(u16::from_le_bytes(b))
    }

    pub fn read_i16(&self, offset: usize) -> Option<i16> {
        self.read_u16(offset).map(|v| v as i16)
    }

    pub fn read_u32(&self, offset: usize) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_bytes_into(offset, &mut b)
            .then_some(u32::from_le_bytes(b))
    }

    pub fn read_i32(&self, offset: usize) -> Option<i32> {
        self.read_u32(offset).map(|v| v as i32)
    }

    pub fn read_u64(&self, offset: usize) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_bytes_into(offset, &mut b)
            .then_some(u64::from_le_bytes(b))
    }
}

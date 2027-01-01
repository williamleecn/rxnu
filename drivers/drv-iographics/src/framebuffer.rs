#![forbid(unsafe_code)]

//! macOS 15.2 `IOFramebuffer` service, `FramebufferBackend` trait, `DisplayModeDesc`,
//! 60Hz VBL `OSNotificationHeader64` delivery, active framebuffer ticker registry,
//! and `publish_framebuffer_tree`.

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
pub use crate::fb_user_client::{IoFramebufferSharedUserClient, IoFramebufferUserClient};
use crate::wire::{
    IoColorEntry, IoDetailedTimingV2, IoDisplayModeInfo, IoFbDisplayModeDescription, IoGBounds,
    IoPixelInformation, SharedPageBuffer, StdFbShmemLayout,
};

pub(crate) static NEXT_DEPENDENT_ID: AtomicU64 = AtomicU64::new(0x0000_0001_0000_0001);
static ACTIVE_FB_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_FRAMEBUFFERS: IrqRwLock<Vec<Weak<IoFramebufferService>>> = IrqRwLock::new(Vec::new());
static HAS_DISPLAY_BOUNDS_CHANGE_HOOK: AtomicBool = AtomicBool::new(false);
static DISPLAY_BOUNDS_CHANGE_HOOK: IrqRwLock<Option<fn(u32, u32)>> = IrqRwLock::new(None);
static HAS_HID_QUEUE_BOUNDS_CHANGE_HOOK: AtomicBool = AtomicBool::new(false);
static HID_QUEUE_BOUNDS_CHANGE_HOOK: IrqRwLock<Option<fn(u32, u32)>> = IrqRwLock::new(None);
static DISPLAY_ACTIVITY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Registers a kernel hook invoked whenever `IOFramebuffer` commits a new logical screen size
/// (via `extSetBounds`), keeping `IOHIDSystem` and tablet scaling in sync.
pub fn register_display_bounds_change_hook(hook: Option<fn(u32, u32)>) {
    let mut guard = DISPLAY_BOUNDS_CHANGE_HOOK.write();
    *guard = hook;
    HAS_DISPLAY_BOUNDS_CHANGE_HOOK.store(hook.is_some(), Ordering::Release);
}

/// Registers a kernel hook invoked whenever `IOHIDUserClient` updates `IOHIDSystem` logical cursor
/// bounds directly, keeping the VirtIO-Tablet `HidEventQueue` in sync without re-locking `IOHIDSystem`.
pub fn register_hid_queue_bounds_change_hook(hook: Option<fn(u32, u32)>) {
    let mut guard = HID_QUEUE_BOUNDS_CHANGE_HOOK.write();
    *guard = hook;
    HAS_HID_QUEUE_BOUNDS_CHANGE_HOOK.store(hook.is_some(), Ordering::Release);
}

/// Notifies the registered display-bounds callback (if any) of updated logical screen dimensions.
pub fn notify_display_bounds_changed(width: u32, height: u32) {
    if width == 0 || height == 0 || !HAS_DISPLAY_BOUNDS_CHANGE_HOOK.load(Ordering::Acquire) {
        return;
    }
    let hook = *DISPLAY_BOUNDS_CHANGE_HOOK.read();
    if let Some(f) = hook {
        f(width, height);
    }
}

/// Notifies the VirtIO-Tablet `HidEventQueue` of updated logical cursor bounds from `IOHIDUserClient`.
pub fn notify_hid_queue_bounds_changed(width: u32, height: u32) {
    if width == 0 || height == 0 || !HAS_HID_QUEUE_BOUNDS_CHANGE_HOOK.load(Ordering::Acquire) {
        return;
    }
    let hook = *HID_QUEUE_BOUNDS_CHANGE_HOOK.read();
    if let Some(f) = hook {
        f(width, height);
    }
}

/// Signals interactive display/HID activity so adaptive VBlank scanout flushers immediately
/// resume full 60 Hz scanning with zero wakeup latency.
#[inline]
pub fn notify_display_activity() {
    DISPLAY_ACTIVITY_SEQ.fetch_add(1, Ordering::Release);
}

/// Returns the monotonically increasing interactive display/HID activity counter.
#[inline]
pub fn display_activity_seq() -> u64 {
    DISPLAY_ACTIVITY_SEQ.load(Ordering::Acquire)
}

/// Registers `fb` in the global 60Hz VBL ticker list (pruning dropped weak references).
pub fn register_active_framebuffer(fb: &Arc<IoFramebufferService>) {
    let mut g = ACTIVE_FRAMEBUFFERS.write();
    g.retain(|w| w.strong_count() > 0);
    let dep_id = fb.dependent_id();
    let already_present = g
        .iter()
        .filter_map(Weak::upgrade)
        .any(|existing| existing.dependent_id() == dep_id);
    if !already_present {
        g.push(Arc::downgrade(fb));
    }
    ACTIVE_FB_COUNT.store(g.len(), Ordering::Release);
}

/// Returns the number of currently live `IoFramebufferService` instances in the global VBL registry.
#[inline]
pub fn active_framebuffer_count() -> usize {
    ACTIVE_FB_COUNT.load(Ordering::Acquire)
}

/// Pumps one 60Hz vertical-blanking interval across all active `IoFramebufferService` instances,
/// updating `StdFBShmem_t`, delivering `OSNotificationHeader64` (`msgh_id = 53`) VBL notifications,
/// and triggering backend scanout flushes (e.g. `VirtioFramebufferBackend` software VRAM flush).
pub fn tick_all_framebuffers_vblank(now_ns: u64) -> usize {
    if ACTIVE_FB_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let (live, needs_prune): (Vec<Arc<IoFramebufferService>>, bool) = {
        let g = ACTIVE_FRAMEBUFFERS.read();
        let mut upgraded = Vec::with_capacity(g.len());
        let mut dead = false;
        for w in g.iter() {
            if let Some(arc) = w.upgrade() {
                upgraded.push(arc);
            } else {
                dead = true;
            }
        }
        (upgraded, dead)
    };
    if needs_prune {
        let mut g = ACTIVE_FRAMEBUFFERS.write();
        g.retain(|w| w.strong_count() > 0);
        ACTIVE_FB_COUNT.store(g.len(), Ordering::Release);
    }
    let ts = if now_ns == 0 { monotonic_ns() } else { now_ns };
    for fb in &live {
        fb.notify_vblank_at(ts);
    }
    live.len()
}

/// High-level display mode descriptor returned by a `FramebufferBackend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayModeDesc {
    pub mode_id: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub bits_per_pixel: u32,
    pub bytes_per_row: u32,
    pub flags: u32,
    pub apple_timing_id: u32,
    pub image_width_mm: u16,
    pub image_height_mm: u16,
}

impl DisplayModeDesc {
    pub fn simple_32bpp(mode_id: i32, width: u32, height: u32, refresh_hz: u32) -> Self {
        Self {
            mode_id,
            width,
            height,
            refresh_hz,
            bits_per_pixel: 32,
            bytes_per_row: width.saturating_mul(4),
            flags: K_IO_DISPLAY_MODE_VALID_FLAG
                | K_IO_DISPLAY_MODE_SAFE_FLAG
                | K_IO_DISPLAY_MODE_DEFAULT_FLAG
                | K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG,
            apple_timing_id: 0,
            image_width_mm: ((width * 26) / 100).clamp(100, 1200) as u16,
            image_height_mm: ((height * 26) / 100).clamp(80, 900) as u16,
        }
    }

    pub fn to_mode_info(&self) -> IoDisplayModeInfo {
        IoDisplayModeInfo {
            nominal_width: self.width,
            nominal_height: self.height,
            refresh_rate: self.refresh_hz << 16,
            max_depth_index: 0,
            flags: self.flags,
            image_width: self.image_width_mm,
            image_height: self.image_height_mm,
            reserved: [0; 3],
        }
    }

    pub fn to_pixel_info(&self) -> IoPixelInformation {
        let bpr = if self.bytes_per_row != 0 {
            self.bytes_per_row
        } else {
            self.width.saturating_mul((self.bits_per_pixel / 8).max(1))
        };
        let mut info = IoPixelInformation::direct_32bpp(self.width, self.height, bpr);
        info.bits_per_pixel = self.bits_per_pixel;
        info
    }

    pub fn to_detailed_timing_v2(&self) -> IoDetailedTimingV2 {
        let h_blank = 160u32;
        let v_blank = 45u32;
        let hz = self.refresh_hz.max(1) as u64;
        let pclk =
            (self.width as u64 + h_blank as u64) * (self.height as u64 + v_blank as u64) * hz;
        IoDetailedTimingV2 {
            pixel_clock: pclk,
            min_pixel_clock: pclk,
            max_pixel_clock: pclk,
            horizontal_active: self.width,
            horizontal_blanking: h_blank,
            horizontal_sync_offset: 48,
            horizontal_sync_pulse_width: 32,
            vertical_active: self.height,
            vertical_blanking: v_blank,
            vertical_sync_offset: 3,
            vertical_sync_pulse_width: 6,
            num_links: 1,
            ..IoDetailedTimingV2::default()
        }
    }

    pub fn to_mode_description(&self) -> IoFbDisplayModeDescription {
        IoFbDisplayModeDescription {
            info: self.to_mode_info(),
            apple_timing_id: self.apple_timing_id,
            timing_flags: K_IO_TIMING_FLAG_VALID,
            detailed: self.to_detailed_timing_v2(),
        }
    }
}

/// Hardware abstraction trait implemented by concrete framebuffer drivers.
pub trait FramebufferBackend: Send + Sync + 'static {
    fn driver_class_name(&self) -> &'static str;
    fn display_modes(&self) -> Vec<DisplayModeDesc>;
    fn current_mode(&self) -> (i32, i32);
    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn>;
    fn vram_phys_frames(&self) -> Vec<u64>;
    fn vram_size_bytes(&self) -> u64;

    fn vram_aperture_offset(&self, _mode_id: i32) -> u64 {
        0
    }
    fn edid_bytes(&self) -> Option<Vec<u8>> {
        None
    }
    fn supports_hw_cursor(&self) -> bool {
        true
    }
    fn max_cursor_size(&self) -> (u32, u32) {
        (64, 64)
    }
    fn set_cursor_image(
        &self,
        _frame: u32,
        _width: u32,
        _height: u32,
        _hot_x: i16,
        _hot_y: i16,
        _rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_cursor_state(
        &self,
        _x: i32,
        _y: i32,
        _visible: bool,
        _frame: u32,
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_gamma_table(
        &self,
        _channels: u32,
        _count: u32,
        _width: u32,
        _data: &[u8],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_clut(
        &self,
        _start_index: u32,
        _options: u32,
        _entries: &[IoColorEntry],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn present_damage(&self, _x: u32, _y: u32, _w: u32, _h: u32) -> Result<(), KernReturn> {
        Ok(())
    }
    fn on_vblank_tick(&self) {}
    fn get_attribute(&self, _attr: u32) -> Option<u64> {
        None
    }
    fn set_attribute(&self, _attr: u32, _value: u64) -> Result<bool, KernReturn> {
        Ok(false)
    }
    fn extra_properties(&self, _out: &mut PropMap) {}
    fn display_connect_flags(&self) -> u32 {
        K_IO_DISPLAY_CONNECT_DEFAULT_FLAGS
    }
    /// Unaccelerated UEFI GOP (`AppleGOPFramebuffer`) returns `""` so `IOAccelTypes` / `IOAccelIndex`
    /// are omitted, routing `SkyLight` directly onto its software `kIOFBVRAMMemory` compositor.
    fn accel_types(&self) -> &'static str {
        if self.driver_class_name() == "AppleGOPFramebuffer" {
            ""
        } else {
            "IOAccel"
        }
    }
    fn has_hardware_accelerator(&self) -> bool {
        !self.accel_types().is_empty()
    }
}

#[path = "fb_state_p64.rs"]
mod fb_state_p64;
pub(crate) use fb_state_p64::*;

#[path = "fb_service.rs"]
mod fb_service;
pub use fb_service::*;

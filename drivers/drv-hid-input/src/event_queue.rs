//! Shared `HidEventWire` wire format, `EV_ABS` coordinate scaling, and `HidEventQueue`
//! bridging VirtIO evdev input to `drv_iographics::IoHidSystemService`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use drv_iographics::{IoGBounds, IoHidSystemService};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;

use crate::consts::*;

/// Scales a raw `EV_ABS` tablet coordinate in `[abs_min, abs_max]` onto `[0, screen_extent - 1]`.
pub fn scale_tablet_abs_to_screen(
    abs_val: i32,
    abs_min: i32,
    abs_max: i32,
    screen_extent: u32,
) -> u32 {
    let (min_i64, max_i64) = (abs_min as i64, abs_max as i64);
    if screen_extent <= 1 || max_i64 <= min_i64 {
        return 0;
    }
    let clamped = (abs_val as i64).clamp(min_i64, max_i64);
    let num = ((clamped - min_i64) as u64) * ((screen_extent - 1) as u64);
    let den = (max_i64 - min_i64) as u64;
    ((num + den / 2) / den) as u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidEventWire {
    pub timestamp_ns: u64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

impl HidEventWire {
    pub const SIZE: usize = 16;

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[8..10].copy_from_slice(&self.ev_type.to_le_bytes());
        out[10..12].copy_from_slice(&self.code.to_le_bytes());
        out[12..16].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            timestamp_ns: u64::from_le_bytes(b[0..8].try_into().ok()?),
            ev_type: u16::from_le_bytes(b[8..10].try_into().ok()?),
            code: u16::from_le_bytes(b[10..12].try_into().ok()?),
            value: i32::from_le_bytes(b[12..16].try_into().ok()?),
        })
    }
}

type CursorMoveCallback = Arc<dyn Fn(u32, u32) + Send + Sync>;

pub struct HidEventQueue {
    events: IrqSpinLock<VecDeque<HidEventWire>>,
    total_events: AtomicU64,
    screen_w: AtomicU32,
    screen_h: AtomicU32,
    pointer_x: AtomicU32,
    pointer_y: AtomicU32,
    abs_max_x: AtomicU32,
    abs_max_y: AtomicU32,
    cursor_hook: IrqSpinLock<Option<CursorMoveCallback>>,
    hid_system: IrqSpinLock<Option<Arc<IoHidSystemService>>>,
}

impl HidEventQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: IrqSpinLock::new(VecDeque::new()),
            total_events: AtomicU64::new(0),
            screen_w: AtomicU32::new(HID_DEFAULT_SCREEN_WIDTH),
            screen_h: AtomicU32::new(HID_DEFAULT_SCREEN_HEIGHT),
            pointer_x: AtomicU32::new(HID_DEFAULT_SCREEN_WIDTH / 2),
            pointer_y: AtomicU32::new(HID_DEFAULT_SCREEN_HEIGHT / 2),
            abs_max_x: AtomicU32::new(VIRTIO_TABLET_DEFAULT_ABS_MAX as u32),
            abs_max_y: AtomicU32::new(VIRTIO_TABLET_DEFAULT_ABS_MAX as u32),
            cursor_hook: IrqSpinLock::new(None),
            hid_system: IrqSpinLock::new(None),
        })
    }

    /// Attaches the canonical `drv_iographics::IoHidSystemService` so all VirtIO evdev events,
    /// screen bounds, and tablet axis ranges mirror into `EvGlobals` and `IOHIDUserClient`.
    pub fn attach_hid_system(&self, svc: Arc<IoHidSystemService>) {
        let w = self.screen_w.load(Ordering::Acquire).min(i16::MAX as u32) as i16;
        let h = self.screen_h.load(Ordering::Acquire).min(i16::MAX as u32) as i16;
        let abs_x = self.abs_max_x.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
        let abs_y = self.abs_max_y.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
        svc.set_cursor_bounds(IoGBounds {
            minx: 0,
            maxx: w,
            miny: 0,
            maxy: h,
        });
        svc.set_abs_range(abs_x, abs_y);
        *self.hid_system.lock() = Some(svc);
    }

    pub fn attached_hid_system(&self) -> Option<Arc<IoHidSystemService>> {
        self.hid_system.lock().clone()
    }

    pub fn set_screen_bounds_only(&self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        self.screen_w.store(w, Ordering::Release);
        self.screen_h.store(h, Ordering::Release);
    }

    pub fn screen_bounds(&self) -> (u32, u32) {
        (
            self.screen_w.load(Ordering::Acquire),
            self.screen_h.load(Ordering::Acquire),
        )
    }

    pub fn configure_screen_bounds(&self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        self.set_screen_bounds_only(w, h);
        let svc = self.hid_system.lock().clone();
        if let Some(svc) = svc {
            svc.set_cursor_bounds(IoGBounds {
                minx: 0,
                maxx: w.min(i16::MAX as u32) as i16,
                miny: 0,
                maxy: h.min(i16::MAX as u32) as i16,
            });
        }
    }

    pub fn configure_tablet_abs_max(&self, max_x: u32, max_y: u32) {
        if max_x > 0 {
            self.abs_max_x.store(max_x, Ordering::Release);
        }
        if max_y > 0 {
            self.abs_max_y.store(max_y, Ordering::Release);
        }
        let svc = self.hid_system.lock().clone();
        if let Some(svc) = svc {
            let cur_x = self.abs_max_x.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
            let cur_y = self.abs_max_y.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
            svc.set_abs_range(cur_x, cur_y);
        }
    }

    pub fn set_cursor_move_hook<F>(&self, hook: F)
    where
        F: Fn(u32, u32) + Send + Sync + 'static,
    {
        *self.cursor_hook.lock() = Some(Arc::new(hook));
    }

    pub fn pointer_position(&self) -> (u32, u32) {
        (
            self.pointer_x.load(Ordering::Acquire),
            self.pointer_y.load(Ordering::Acquire),
        )
    }

    pub fn total_events_pushed(&self) -> u64 {
        self.total_events.load(Ordering::Acquire)
    }

    pub fn push_event(&self, ev_type: u16, code: u16, value: i32) {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        let mut moved = false;
        let sw = self.screen_w.load(Ordering::Acquire).max(1);
        let sh = self.screen_h.load(Ordering::Acquire).max(1);

        match (ev_type, code) {
            (HID_EV_ABS, ABS_X) => {
                let max_x = self.abs_max_x.load(Ordering::Acquire) as i32;
                let nx = scale_tablet_abs_to_screen(value, 0, max_x.max(1), sw);
                self.pointer_x.store(nx, Ordering::Release);
                moved = true;
            }
            (HID_EV_ABS, ABS_Y) => {
                let max_y = self.abs_max_y.load(Ordering::Acquire) as i32;
                let ny = scale_tablet_abs_to_screen(value, 0, max_y.max(1), sh);
                self.pointer_y.store(ny, Ordering::Release);
                moved = true;
            }
            (HID_EV_REL, REL_X) => {
                let cur = self.pointer_x.load(Ordering::Acquire) as i64;
                let nx = (cur + (value as i64)).clamp(0, (sw - 1) as i64) as u32;
                self.pointer_x.store(nx, Ordering::Release);
                moved = true;
            }
            (HID_EV_REL, REL_Y) => {
                let cur = self.pointer_y.load(Ordering::Acquire) as i64;
                let ny = (cur + (value as i64)).clamp(0, (sh - 1) as i64) as u32;
                self.pointer_y.store(ny, Ordering::Release);
                moved = true;
            }
            _ => {}
        }

        let ts = monotonic_ns();
        {
            let mut g = self.events.lock();
            if g.len() < 256 {
                g.push_back(HidEventWire {
                    timestamp_ns: ts,
                    ev_type,
                    code,
                    value,
                });
            }
        }

        let svc = self.hid_system.lock().clone();
        if let Some(svc) = svc {
            svc.post_evdev_event(ev_type, code, value, ts);
        }

        if moved || (ev_type == HID_EV_SYN && code == 0) {
            let (px, py) = self.pointer_position();
            let hook = self.cursor_hook.lock().clone();
            if let Some(cb) = hook {
                cb(px, py);
            }
        }
    }

    /// Delivers a coalesced `(abs_x, abs_y)` hardware tablet movement as a single atomic pointer
    /// update (1 `IOHIDSystem` `NX_MOUSEMOVED` + 1 cursor callback) instead of staircase X/Y splits.
    pub fn push_coalesced_abs_move(&self, abs_x: Option<i32>, abs_y: Option<i32>) {
        if abs_x.is_none() && abs_y.is_none() {
            return;
        }
        let sw = self.screen_w.load(Ordering::Acquire).max(1);
        let sh = self.screen_h.load(Ordering::Acquire).max(1);
        let ts = monotonic_ns();
        if let Some(vx) = abs_x {
            let max_x = self.abs_max_x.load(Ordering::Acquire) as i32;
            let nx = scale_tablet_abs_to_screen(vx, 0, max_x.max(1), sw);
            self.pointer_x.store(nx, Ordering::Release);
            self.total_events.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(vy) = abs_y {
            let max_y = self.abs_max_y.load(Ordering::Acquire) as i32;
            let ny = scale_tablet_abs_to_screen(vy, 0, max_y.max(1), sh);
            self.pointer_y.store(ny, Ordering::Release);
            self.total_events.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut g = self.events.lock();
            if let Some(vx) = abs_x {
                if g.len() < 256 {
                    g.push_back(HidEventWire {
                        timestamp_ns: ts,
                        ev_type: HID_EV_ABS,
                        code: ABS_X,
                        value: vx,
                    });
                }
            }
            if let Some(vy) = abs_y {
                if g.len() < 256 {
                    g.push_back(HidEventWire {
                        timestamp_ns: ts,
                        ev_type: HID_EV_ABS,
                        code: ABS_Y,
                        value: vy,
                    });
                }
            }
        }
        let svc = self.hid_system.lock().clone();
        if let Some(svc) = svc {
            svc.post_evdev_abs_xy(abs_x, abs_y, ts);
        }
        let (px, py) = self.pointer_position();
        let hook = self.cursor_hook.lock().clone();
        if let Some(cb) = hook {
            cb(px, py);
        }
    }

    /// Flushes any deferred coalesced pointer-motion wakeup in `IOHIDSystem` once its pacing
    /// window elapses so resting pointer coordinates at the end of a sweep are never stuck.
    pub fn flush_deferred_hid_notify(&self) -> bool {
        let svc = self.hid_system.lock().clone();
        if let Some(svc) = svc {
            return svc.flush_deferred_move_notify(monotonic_ns());
        }
        false
    }

    pub fn readable_bytes(&self) -> usize {
        self.events.lock().len() * HidEventWire::SIZE
    }

    pub fn read_wire_bytes(&self, dst: &mut [u8]) -> usize {
        let mut g = self.events.lock();
        let mut written = 0usize;
        while written + HidEventWire::SIZE <= dst.len() {
            let Some(ev) = g.pop_front() else {
                break;
            };
            dst[written..written + HidEventWire::SIZE].copy_from_slice(&ev.encode());
            written += HidEventWire::SIZE;
        }
        written
    }
}

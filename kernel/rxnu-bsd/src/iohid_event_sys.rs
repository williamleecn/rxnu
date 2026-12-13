#![forbid(unsafe_code)]

//! Stage M146 (`v28.1.0`, Phase XXX) — Darwin IOKit `IOHIDSystem` / `IOHIDEventSystem`
//! Unified Input Synthesis Bus (`/dev/iohid`):
//! - Bounded `IOHID_RING_CAPACITY` (`64`) `EvGlobals` FIFO event ring (drop-oldest on overflow)
//! - Modifier bitmask & `IOHID_LED_CAPS_LOCK` (`1 << 0`) keyboard LED state machine
//! - Ballistic 2x cursor acceleration (`abs(dx) > 4 || abs(dy) > 4`, 1x otherwise) clamped to
//!   root-configurable display bounds (`default 1280x800`, minimum `64x64`)
//! - `sysctl [1, 227]` (`kern.iohid_event_sys_summary`).

pub use crate::iohid_event_sys_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/iohid` `IOHIDSystem` / `IOHIDEventSystem` unified input synthesis instance.
pub static GLOBAL_IOHID_EVENT_SYS: IohidEventSysSubsystem = IohidEventSysSubsystem::new();

struct IohidEventSysState {
    ring: [IohidPostEventWire; IOHID_RING_CAPACITY],
    ring_head: usize,
    ring_len: usize,
    width: u32,
    height: u32,
    cursor_x: u32,
    cursor_y: u32,
    modifier_flags: u32,
    led_mask: u8,
}

impl IohidEventSysState {
    const fn new() -> Self {
        Self {
            ring: [IohidPostEventWire::zeroed(); IOHID_RING_CAPACITY],
            ring_head: 0,
            ring_len: 0,
            width: IOHID_DEFAULT_WIDTH,
            height: IOHID_DEFAULT_HEIGHT,
            cursor_x: 0,
            cursor_y: 0,
            modifier_flags: 0,
            led_mask: 0,
        }
    }

    #[inline]
    fn enqueue_fifo(&mut self, ev: IohidPostEventWire) -> bool {
        if self.ring_len < IOHID_RING_CAPACITY {
            let tail = (self.ring_head + self.ring_len) % IOHID_RING_CAPACITY;
            self.ring[tail] = ev;
            self.ring_len += 1;
            false
        } else {
            // Bounded ring full: overwrite oldest slot at `ring_head` and advance head.
            self.ring[self.ring_head] = ev;
            self.ring_head = (self.ring_head + 1) % IOHID_RING_CAPACITY;
            true
        }
    }

    #[inline]
    fn dequeue_fifo(&mut self) -> Option<IohidPostEventWire> {
        if self.ring_len == 0 {
            return None;
        }
        let ev = self.ring[self.ring_head];
        self.ring_head = (self.ring_head + 1) % IOHID_RING_CAPACITY;
        self.ring_len -= 1;
        if self.ring_len == 0 {
            self.ring_head = 0;
        }
        Some(ev)
    }
}

/// Kernel-wide Stage M146 (`v28.1.0`) Darwin IOKit `IOHIDSystem` / `IOHIDEventSystem`
/// Unified Input Synthesis Bus (`/dev/iohid`).
pub struct IohidEventSysSubsystem {
    state: IrqRwLock<IohidEventSysState>,
    events_posted: AtomicU64,
    events_dequeued: AtomicU64,
    events_dropped: AtomicU64,
}

impl Default for IohidEventSysSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IohidEventSysSubsystem {
    /// Const-constructible `IohidEventSysSubsystem` initialized to `1280x800` display bounds,
    /// cursor `(0, 0)`, zero modifier/LED flags, and an empty 64-slot `EvGlobals` FIFO ring.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IohidEventSysState::new()),
            events_posted: AtomicU64::new(0),
            events_dequeued: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
        }
    }

    /// Updates the display screen bounds for cursor clamping (`Eperm` if `caller_euid != 0`,
    /// `Einval` if `width < 64 || height < 64`) and clamps current `(cursor_x, cursor_y)` into
    /// `(0..width, 0..height)`.
    pub fn set_display_bounds_raw(
        &self,
        caller_euid: u32,
        width: u32,
        height: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if width < IOHID_MIN_DISPLAY_DIM || height < IOHID_MIN_DISPLAY_DIM {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        st.width = width;
        st.height = height;
        st.cursor_x = st.cursor_x.min(width - 1);
        st.cursor_y = st.cursor_y.min(height - 1);
        Ok(())
    }

    /// Synthesizes and posts an `NX_*` HID input event (`1 | 2 | 5 | 10 | 11 | 12`):
    /// - Updates `modifier_flags = modifiers` and toggles `IOHID_LED_CAPS_LOCK` in `led_mask`
    ///   iff `(modifiers & IOHID_MOD_CAPS_LOCK) != 0`.
    /// - Applies 2x pointer acceleration (`(dx as i64) * 2`, `(dy as i64) * 2`) when
    ///   `abs(dx) > 4 || abs(dy) > 4` (1x otherwise), clamping cursor coordinates within
    ///   `0..=(width - 1)` and `0..=(height - 1)`.
    /// - Enqueues synthesized `IohidPostEventWire` into the bounded 64-entry FIFO ring
    ///   (dropping oldest event if full), increments `events_posted`, and returns
    ///   `Ok((cursor_x, cursor_y))`.
    pub fn post_hid_event_raw(
        &self,
        event_type: u32,
        key_or_btn: u16,
        dx: i16,
        dy: i16,
        modifiers: u32,
    ) -> BsdResult<(u32, u32)> {
        if !is_valid_nx_event_type(event_type) {
            return Err(Errno::Einval);
        }
        let (cx, cy, dropped) = {
            let mut st = self.state.write();
            st.modifier_flags = modifiers;
            if (modifiers & IOHID_MOD_CAPS_LOCK) != 0 {
                st.led_mask |= IOHID_LED_CAPS_LOCK;
            } else {
                st.led_mask &= !IOHID_LED_CAPS_LOCK;
            }

            let scale: i64 =
                if dx.unsigned_abs() > IOHID_ACCEL_THRESHOLD || dy.unsigned_abs() > IOHID_ACCEL_THRESHOLD {
                    2
                } else {
                    1
                };
            let accel_dx = i64::from(dx) * scale;
            let accel_dy = i64::from(dy) * scale;
            let max_x = i64::from(st.width.saturating_sub(1));
            let max_y = i64::from(st.height.saturating_sub(1));
            let next_x = (i64::from(st.cursor_x) + accel_dx).clamp(0, max_x) as u32;
            let next_y = (i64::from(st.cursor_y) + accel_dy).clamp(0, max_y) as u32;
            st.cursor_x = next_x;
            st.cursor_y = next_y;

            let ev = IohidPostEventWire {
                event_type,
                key_or_btn,
                dx,
                dy,
                pad: 0,
                modifiers,
                out_cursor_x: next_x,
                out_cursor_y: next_y,
            };
            let overflowed = st.enqueue_fifo(ev);
            (next_x, next_y, overflowed)
        };

        self.events_posted.fetch_add(1, Ordering::Relaxed);
        if dropped {
            self.events_dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok((cx, cy))
    }

    /// Pops the oldest synthesized `IohidPostEventWire` from the `EvGlobals` FIFO ring and
    /// increments `events_dequeued` when an event was present.
    pub fn dequeue_hid_event_raw(&self) -> Option<IohidPostEventWire> {
        let ev = self.state.write().dequeue_fifo()?;
        self.events_dequeued.fetch_add(1, Ordering::Relaxed);
        Some(ev)
    }

    /// Returns the current clamped `(cursor_x, cursor_y)` pointer coordinates.
    #[inline]
    pub fn cursor_position(&self) -> (u32, u32) {
        let st = self.state.read();
        (st.cursor_x, st.cursor_y)
    }

    /// Returns the current `(width, height)` display cursor bounds.
    #[inline]
    pub fn display_bounds(&self) -> (u32, u32) {
        let st = self.state.read();
        (st.width, st.height)
    }

    /// Returns the current active `IOHID_MOD_*` keyboard modifier bitmask.
    #[inline]
    pub fn modifier_flags(&self) -> u32 {
        self.state.read().modifier_flags
    }

    /// Returns the current active `IOHID_LED_*` hardware indicator LED mask.
    #[inline]
    pub fn led_mask(&self) -> u8 {
        self.state.read().led_mask
    }

    /// Serves a newline-terminated human-readable `/dev/iohid` summary snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iohid`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `IOHIDSystem` `/dev/iohid` character device `ioctl` commands:
    /// - `IOHID_IOC_POST_EVENT` (`0xC018_4801`)
    /// - `IOHID_IOC_DEQUEUE_EVENT` (`0xC018_4802`, returns `Err(Errno::Eagain)` when ring empty)
    /// - `IOHID_IOC_SET_BOUNDS` (`0x8008_4803`)
    pub fn ioctl_dev_iohid(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            IOHID_IOC_POST_EVENT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOHID_POST_EVENT_WIRE_LEN)?;
                let mut req = IohidPostEventWire::decode(&raw).ok_or(Errno::Einval)?;
                let (cx, cy) = self.post_hid_event_raw(
                    req.event_type,
                    req.key_or_btn,
                    req.dx,
                    req.dy,
                    req.modifiers,
                )?;
                req.out_cursor_x = cx;
                req.out_cursor_y = cy;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            IOHID_IOC_DEQUEUE_EVENT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOHID_POST_EVENT_WIRE_LEN)?;
                let _ = IohidPostEventWire::decode(&raw).ok_or(Errno::Einval)?;
                let ev = self.dequeue_hid_event_raw().ok_or(Errno::Eagain)?;
                Self::write_user(proc, ptr, &ev.encode())?;
                Ok(0)
            }
            IOHID_IOC_SET_BOUNDS => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOHID_BOUNDS_WIRE_LEN)?;
                let req = IohidBoundsWire::decode(&raw).ok_or(Errno::Einval)?;
                let caller_euid = proc.euid.load(Ordering::Relaxed);
                self.set_display_bounds_raw(caller_euid, req.width, req.height)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process exit hook invoked by Phase XXX subsystem lifecycle management.
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Returns the number of unread HID events currently queued in the 64-slot ring.
    #[inline]
    pub fn queued_events_count(&self) -> usize {
        self.state.read().ring_len
    }

    /// Returns the cumulative count of HID events posted into `/dev/iohid`.
    #[inline]
    pub fn events_posted_count(&self) -> u64 {
        self.events_posted.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of HID events dequeued from `/dev/iohid`.
    #[inline]
    pub fn events_dequeued_count(&self) -> u64 {
        self.events_dequeued.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of oldest ring events overwritten on ring overflow.
    #[inline]
    pub fn events_dropped_count(&self) -> u64 {
        self.events_dropped.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.iohid_event_sys_summary` (`[1, 227]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        let (queued, cx, cy, mods, leds) = {
            let st = self.state.read();
            (
                st.ring_len,
                st.cursor_x,
                st.cursor_y,
                st.modifier_flags,
                st.led_mask,
            )
        };
        format!(
            "queued_events={} cursor={}x{} modifiers=0x{:x} leds=0x{:x} posted={} dequeued={}",
            queued,
            cx,
            cy,
            mods,
            leds,
            self.events_posted_count(),
            self.events_dequeued_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU subsystem hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}

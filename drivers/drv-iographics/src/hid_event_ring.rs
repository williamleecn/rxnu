//! `EvOffsets` + `EvGlobals` shared-memory event ring state and Mach notification wakeup
//! dispatcher extracted from `hid_system.rs`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, MachMessage, PortName};
use rxnu_osserialize::OsValue;

use crate::consts::*;
use crate::hid_keymap::NxEventRecord;
use crate::shmem_wire::{set_iographics_port_wake_hook, wake_iographics_notification_port};
use crate::wire::{IoGBounds, SharedPageBuffer};

/// Minimum interval (`22 ms`, ~`45.5 Hz`, safely above macOS 15.2 `WindowServer`'s `16.67 ms`
/// frame-coalescing window) between continuous pointer-motion `K_IOHID_EVENT_NOTIFY_ID` Mach
/// wakeups so high-rate `125–500 Hz` hardware tablet/mouse streams never starve `CGXUpdateDisplay()`
/// while keeping `EvGlobals` cursor coordinates live at `500 Hz` and click/start latency at `0 ms`.
pub(super) const HID_MOVE_NOTIFY_MIN_INTERVAL_NS: u64 = 22_000_000;

pub(super) struct HidNotifyEntry {
    pub(super) client_id: u64,
    pub(super) notify_type: u32,
    pub(super) port: Arc<IpcPort>,
    pub(super) refcon: u64,
}

pub(super) struct HidState {
    pub(super) ev_globals: SharedPageBuffer,
    pub(super) shmem_version: u32,
    pub(super) server_opened: bool,
    pub(super) events_enabled: bool,
    pub(super) cursor_enabled: bool,
    pub(super) e_num: u32,
    pub(super) mouse_event_num: u16,
    pub(super) left_button_event_num: u16,
    pub(super) right_button_event_num: u16,
    pub(super) last_click_button: u16,
    pub(super) last_click_time_ns: u64,
    pub(super) last_click_x: i32,
    pub(super) last_click_y: i32,
    pub(super) last_click_modifiers: u32,
    pub(super) click_count: u32,
    pub(super) active_click_time_ns: u64,
    pub(super) active_click_space_x: i32,
    pub(super) active_click_space_y: i32,
    pub(super) head: u32,
    pub(super) tail: u32,
    pub(super) modifiers: u32,
    pub(super) buttons: u32,
    pub(super) cursor_x: i32,
    pub(super) cursor_y: i32,
    pub(super) bounds: IoGBounds,
    pub(super) last_ring3_work_bounds: Option<IoGBounds>,
    pub(super) abs_max_x: i32,
    pub(super) abs_max_y: i32,
    pub(super) total_enqueued: u64,
    pub(super) last_push_coalesced: bool,
    pub(super) last_move_notify_ns: u64,
    pub(super) pending_move_notify: bool,
    pub(super) last_scroll_ns: u64,
    pub(super) last_scroll_dir: i8,
    pub(super) scroll_burst_level: u32,
    pub(super) active_scroll_accel_q16: u32,
    pub(super) notify_ports: Vec<HidNotifyEntry>,
    pub(super) params: BTreeMap<String, OsValue>,
}

impl HidState {
    pub(super) fn new() -> Self {
        let bounds = IoGBounds {
            minx: 0,
            maxx: HID_DEFAULT_BOUNDS_W,
            miny: 0,
            maxy: HID_DEFAULT_BOUNDS_H,
        };
        let ev_globals = SharedPageBuffer::new(EV_GLOBALS_PAGES);
        let mut params = BTreeMap::new();
        params.insert("HIDKeyRepeat".to_string(), OsValue::u64(83_333_333));
        params.insert("HIDInitialKeyRepeat".to_string(), OsValue::u64(500_000_000));
        params.insert("HIDClickTime".to_string(), OsValue::u64(500_000_000));
        params.insert(
            "HIDClickSpace".to_string(),
            OsValue::Array(vec![OsValue::u32(5), OsValue::u32(5)]),
        );
        params.insert("HIDMouseAcceleration".to_string(), OsValue::u32(0x0001_0000));
        params.insert("HIDPointerAcceleration".to_string(), OsValue::u32(0x0000_b000));
        params.insert("HIDScrollAcceleration".to_string(), OsValue::u32(0x0000_5000));
        params.insert("HIDMouseScrollAcceleration".to_string(), OsValue::u32(0x0000_5000));
        params.insert("HIDTrackpadAcceleration".to_string(), OsValue::u32(0x0000_b000));
        params.insert("HIDPointerButtonMode".to_string(), OsValue::u32(2));
        params.insert("HIDF12EjectDelay".to_string(), OsValue::u32(250));
        params.insert("HIDWaitCursorFrameInterval".to_string(), OsValue::u32(33_333_333));
        params.insert("HIDAutoDimTime".to_string(), OsValue::u64(0));
        params.insert("HIDAutoDimThreshold".to_string(), OsValue::u64(0));
        params.insert("HIDAutoDimState".to_string(), OsValue::u32(0));
        params.insert("HIDIdleTime".to_string(), OsValue::u64(0));

        let mut st = Self {
            ev_globals,
            shmem_version: K_IOHID_CURRENT_SHMEM_VERSION,
            server_opened: false,
            events_enabled: true,
            cursor_enabled: true,
            e_num: 1,
            mouse_event_num: 0,
            left_button_event_num: 0,
            right_button_event_num: 0,
            last_click_button: 0,
            last_click_time_ns: 0,
            last_click_x: 0,
            last_click_y: 0,
            last_click_modifiers: 0,
            click_count: 0,
            active_click_time_ns: 500_000_000,
            active_click_space_x: 5,
            active_click_space_y: 5,
            head: 0,
            tail: 0,
            modifiers: 0,
            buttons: 0,
            cursor_x: 0,
            cursor_y: 0,
            bounds,
            last_ring3_work_bounds: None,
            abs_max_x: HID_DEFAULT_ABS_MAX,
            abs_max_y: HID_DEFAULT_ABS_MAX,
            total_enqueued: 0,
            last_push_coalesced: false,
            last_move_notify_ns: 0,
            pending_move_notify: false,
            last_scroll_ns: 0,
            last_scroll_dir: 0,
            scroll_burst_level: 0,
            active_scroll_accel_q16: 0x0000_5000,
            notify_ports: Vec::new(),
            params,
        };
        st.ev_globals
            .write_i32(EV_OFFSETS_OFF_GLOBALS, EV_OFFSETS_SIZE as i32);
        st.ev_globals
            .write_i32(EV_OFFSETS_OFF_SHMEM, EV_GLOBALS_TOTAL_BYTES as i32);
        st.ev_globals.write_u32(EV_GLOBALS_OFF_CURSOR_SEMA, 0);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_VERSION, st.shmem_version);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_STRUCT_SIZE, EV_GLOBALS_TOTAL_BYTES as u32);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_EVENT_LAST, (EV_GLOBALS_RING_CAPACITY - 1) as u32);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_RING_CAPACITY, EV_GLOBALS_RING_CAPACITY as u32);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_RING_OFFSET, EV_GLOBALS_HEADER_SIZE as u32);
        for idx in 0..EV_GLOBALS_RING_CAPACITY {
            let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
            let next_idx = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as i32;
            st.ev_globals.write_i32(off + NX_EQ_OFF_NEXT, next_idx);
            st.ev_globals.write_i32(off + NX_EQ_OFF_SEMA, 0);
        }
        st.sync_header();
        st
    }

    /// Reads `LLEHead` directly from shared physical memory so Ring 3 `WindowServer` consumer
    /// updates made through `UserPmap` PTEs are never overwritten by `sync_header()`.
    pub(super) fn adopt_ring3_head(&mut self) {
        if let Some(shared_head) = self.ev_globals.read_u32(EV_GLOBALS_OFF_EVENT_HEAD) {
            if (shared_head as usize) < EV_GLOBALS_RING_CAPACITY {
                self.head = shared_head;
            }
        }
    }

    /// Commits authoritative logical cursor bounds (from `IOFramebuffer::extSetBounds` or
    /// `IOHIDUserClient`) into both internal state and `EvGlobals.workBounds`, and records
    /// `last_ring3_work_bounds` so stale boot-time `EvGlobals.workBounds` never clobbers a
    /// live HiDPI / resolution switch while still adopting genuinely new Ring 3 writes.
    pub(super) fn apply_bounds(&mut self, bounds: IoGBounds) {
        self.bounds = bounds;
        self.last_ring3_work_bounds = Some(bounds);
        self.ev_globals
            .write_bytes(EV_GLOBALS_OFF_WORK_BOUNDS, &bounds.encode());
    }

    /// Adopts Ring 3 `WindowServer` updates to `EvGlobals.workBounds` (`evg + 0x1c..0x24`,
    /// logical desktop bounds in points — e.g. `1280x800` in Retina 2.0x on `2560x1600`).
    pub(super) fn adopt_ring3_work_bounds(&mut self) -> Option<(u32, u32)> {
        if !self.server_opened {
            return None;
        }
        let raw = self
            .ev_globals
            .read_bytes_vec(EV_GLOBALS_OFF_WORK_BOUNDS, IO_GBOUNDS_SIZE)?;
        let shared = IoGBounds::decode(&raw)?;
        if shared.maxx > shared.minx
            && shared.maxy > shared.miny
            && self.last_ring3_work_bounds != Some(shared)
        {
            self.last_ring3_work_bounds = Some(shared);
            if shared != self.bounds {
                self.bounds = shared;
                return Some((
                    (shared.maxx - shared.minx) as u32,
                    (shared.maxy - shared.miny) as u32,
                ));
            }
        }
        None
    }

    pub(super) fn sync_header(&mut self) {
        self.ev_globals.write_u32(EV_GLOBALS_OFF_ENUM, self.e_num);
        self.ev_globals.write_u32(EV_GLOBALS_OFF_VERSION, self.shmem_version);
        self.ev_globals.write_u32(EV_GLOBALS_OFF_EVENT_HEAD, self.head);
        self.ev_globals.write_u32(EV_GLOBALS_OFF_EVENT_TAIL, self.tail);
        self.ev_globals.write_u32(EV_GLOBALS_OFF_EVENT_FLAGS, self.modifiers);
        self.ev_globals.write_u32(EV_GLOBALS_OFF_BUTTONS, self.buttons);
        let cx16 = self.cursor_x.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let cy16 = self.cursor_y.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        self.ev_globals.write_i16(EV_GLOBALS_OFF_CURSOR_LOC, cx16);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_CURSOR_LOC + 2, cy16);
        self.ev_globals.write_i32(EV_GLOBALS_OFF_CURSOR_X, self.cursor_x);
        self.ev_globals.write_i32(EV_GLOBALS_OFF_CURSOR_Y, self.cursor_y);
        if !self.server_opened {
            self.ev_globals
                .write_bytes(EV_GLOBALS_OFF_WORK_BOUNDS, &self.bounds.encode());
        }
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MINX, self.bounds.minx);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MAXX, self.bounds.maxx);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MINY, self.bounds.miny);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MAXY, self.bounds.maxy);
        self.ev_globals.write_u64(EV_GLOBALS_OFF_TOTAL_ENQUEUED, self.total_enqueued);
    }

    pub(super) fn set_param(&mut self, key: String, val: OsValue) {
        if key == "HIDMouseScrollAcceleration" || key == "HIDScrollAcceleration" {
            if let Some(raw) = val.as_u64() {
                self.active_scroll_accel_q16 = (raw as u32).min(0x0003_0000);
            }
        } else if key == "HIDClickTime" {
            if let Some(raw) = val.as_u64() {
                self.active_click_time_ns = if raw == 0 {
                    500_000_000
                } else {
                    raw.clamp(50_000_000, 5_000_000_000)
                };
            }
        } else if key == "HIDClickSpace" {
            match &val {
                OsValue::Array(items) if items.len() >= 2 => {
                    if let (Some(dx), Some(dy)) = (items[0].as_u64(), items[1].as_u64()) {
                        self.active_click_space_x = (dx as i32).clamp(1, 64);
                        self.active_click_space_y = (dy as i32).clamp(1, 64);
                    }
                }
                OsValue::Data(bytes) if bytes.len() >= 8 => {
                    let dx = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]).abs();
                    let dy = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]).abs();
                    if dx > 0 || dy > 0 {
                        self.active_click_space_x = dx.clamp(1, 64);
                        self.active_click_space_y = dy.clamp(1, 64);
                    }
                }
                OsValue::Data(bytes) if bytes.len() >= 4 => {
                    let dx = (i16::from_le_bytes([bytes[0], bytes[1]]) as i32).abs();
                    let dy = (i16::from_le_bytes([bytes[2], bytes[3]]) as i32).abs();
                    if dx > 0 || dy > 0 {
                        self.active_click_space_x = dx.clamp(1, 64);
                        self.active_click_space_y = dy.clamp(1, 64);
                    }
                }
                OsValue::Number { value, .. } => {
                    let d = (*value as i32).clamp(1, 64);
                    self.active_click_space_x = d;
                    self.active_click_space_y = d;
                }
                _ => {}
            }
        }
        self.params.insert(key, val);
    }

    /// Cancels an active multi-click chain once the cursor moves outside `HIDClickSpace`
    /// (`IOHIDSystem` / `SkyLight` `__IOHIDPointerEventTranslator` semantics).
    pub(super) fn cancel_click_if_moved_out_of_space(&mut self) {
        if self.click_count != 0 {
            let dx = self.cursor_x.saturating_sub(self.last_click_x).abs();
            let dy = self.cursor_y.saturating_sub(self.last_click_y).abs();
            if dx > self.active_click_space_x || dy > self.active_click_space_y {
                self.click_count = 0;
            }
        }
    }

    /// Advances the Darwin multi-click state machine (`click = 1, 2, 3, ...`) for a left/right
    /// mouse button transition and returns `(event_num, click_count)`.
    pub(super) fn record_mouse_button_click(
        &mut self,
        code: u16,
        is_right: bool,
        down: bool,
        was_down: bool,
        timestamp_ns: u64,
    ) -> (u16, u32) {
        if down {
            if !was_down {
                self.mouse_event_num = (self.mouse_event_num % 32767) + 1;
                if is_right {
                    self.right_button_event_num = self.mouse_event_num;
                } else {
                    self.left_button_event_num = self.mouse_event_num;
                }
                let dt = timestamp_ns.saturating_sub(self.last_click_time_ns);
                let dx = self.cursor_x.saturating_sub(self.last_click_x).abs();
                let dy = self.cursor_y.saturating_sub(self.last_click_y).abs();
                let continues_chain = self.click_count > 0
                    && self.last_click_time_ns != 0
                    && timestamp_ns >= self.last_click_time_ns
                    && dt <= self.active_click_time_ns
                    && dx <= self.active_click_space_x
                    && dy <= self.active_click_space_y
                    && self.last_click_button == code
                    && self.last_click_modifiers == self.modifiers;
                self.click_count = if continues_chain {
                    self.click_count.saturating_add(1)
                } else {
                    1
                };
                self.last_click_button = code;
                self.last_click_time_ns = timestamp_ns;
                self.last_click_x = self.cursor_x;
                self.last_click_y = self.cursor_y;
                self.last_click_modifiers = self.modifiers;
            }
            let ev_num = if is_right {
                self.right_button_event_num
            } else {
                self.left_button_event_num
            }
            .max(self.mouse_event_num.max(1));
            (ev_num, self.click_count.max(1))
        } else {
            self.cancel_click_if_moved_out_of_space();
            let ev_num = if is_right {
                let n = self.right_button_event_num;
                self.right_button_event_num = 0;
                n
            } else {
                let n = self.left_button_event_num;
                self.left_button_event_num = 0;
                n
            }
            .max(self.mouse_event_num.max(1));
            (ev_num, self.click_count)
        }
    }

    /// Computes 100%-symmetric `(delta_axis, fixed_delta_q16, point_delta)` for mouse wheel ticks
    /// using the active `HIDMouseScrollAcceleration` / `HIDScrollAcceleration` (16.16 fixed point)
    /// plus velocity acceleration on rapid consecutive ticks in the same direction.
    ///
    /// Magnitude is computed purely in unsigned integer arithmetic before applying `sign`, so
    /// upward (`+`) and downward (`-`) scrolling are mathematically guaranteed to have identical
    /// speed at every slider stop and flick rate.
    pub(super) fn compute_symmetric_scroll_deltas(
        &mut self,
        raw_value: i32,
        timestamp_ns: u64,
    ) -> (i16, i32, i32) {
        if raw_value == 0 {
            return (0, 0, 0);
        }
        let sign: i32 = if raw_value < 0 { -1 } else { 1 };
        let dir: i8 = sign as i8;
        let dt_ns = timestamp_ns.saturating_sub(self.last_scroll_ns);
        if self.last_scroll_ns != 0 && dir == self.last_scroll_dir && dt_ns > 0 && dt_ns < 140_000_000
        {
            let boost = if dt_ns < 45_000_000 { 2 } else { 1 };
            self.scroll_burst_level = (self.scroll_burst_level + boost).min(8);
        } else if self.last_scroll_ns == 0 || dir != self.last_scroll_dir || dt_ns >= 220_000_000 {
            self.scroll_burst_level = 0;
        }
        self.last_scroll_ns = timestamp_ns;
        self.last_scroll_dir = dir;

        // `accel_q16` is in `[0.0 ..= 3.0]` (`0x0000 ..= 0x3_0000`; macOS System Settings slider
        // sweeps `0x0000 ..= 0x1_0000`, default `0x5000` = 0.3125):
        // - slowest (`0.0`):  1.0 lines/tick (10 px), up to 3.0 lines/tick on rapid spin
        // - default (`0.3125`): ~2.9 lines/tick (29 px), up to ~8.6 lines/tick on rapid spin
        // - fastest (`1.0`):  7.0 lines/tick (70 px), up to 21.0 lines/tick (210 px) on rapid spin
        let accel_q16 = (self.active_scroll_accel_q16 as u64).min(0x0003_0000);
        let base_q16: u64 = 0x0001_0000 + accel_q16 * 6;
        let vel_quarters: u64 = 4 + (self.scroll_burst_level as u64); // 1.0x .. 3.0x
        let mag: u64 = (raw_value as i64).unsigned_abs().clamp(1, 32);
        let fixed_mag: u64 = ((mag * base_q16 * vel_quarters) / 4).min(64 * 0x0001_0000);
        let lines_mag: u64 = ((fixed_mag + 0x8000) >> 16).max(1).min(i16::MAX as u64);
        let points_mag: u64 = ((fixed_mag * 10 + 0x8000) >> 16).max(10).min(i32::MAX as u64);

        (
            (sign * (lines_mag as i32)) as i16,
            sign * (fixed_mag as i32),
            sign * (points_mag as i32),
        )
    }

    pub(super) fn clamp_cursor(&mut self) {
        let min_x = self.bounds.minx as i32;
        let max_x = ((self.bounds.maxx as i32) - 1).max(min_x);
        let min_y = self.bounds.miny as i32;
        let max_y = ((self.bounds.maxy as i32) - 1).max(min_y);
        self.cursor_x = self.cursor_x.clamp(min_x, max_x);
        self.cursor_y = self.cursor_y.clamp(min_y, max_y);
    }

    pub(super) fn move_event_type(&self) -> u32 {
        if (self.buttons & 1) != 0 {
            NX_LMOUSEDRAGGED
        } else if (self.buttons & 2) != 0 {
            NX_RMOUSEDRAGGED
        } else {
            NX_MOUSEMOVED
        }
    }

    fn try_coalesce_tail_move(
        &mut self,
        slot_bytes: &[u8; NX_EQ_ELEMENT_SIZE],
        force_coalesce: bool,
    ) -> bool {
        let ev_type = u32::from_le_bytes([
            slot_bytes[NX_EQ_OFF_TYPE],
            slot_bytes[NX_EQ_OFF_TYPE + 1],
            slot_bytes[NX_EQ_OFF_TYPE + 2],
            slot_bytes[NX_EQ_OFF_TYPE + 3],
        ]);
        if !matches!(ev_type, NX_MOUSEMOVED | NX_LMOUSEDRAGGED | NX_RMOUSEDRAGGED) {
            return false;
        }
        let flags = u32::from_le_bytes([
            slot_bytes[NX_EQ_OFF_FLAGS],
            slot_bytes[NX_EQ_OFF_FLAGS + 1],
            slot_bytes[NX_EQ_OFF_FLAGS + 2],
            slot_bytes[NX_EQ_OFF_FLAGS + 3],
        ]);
        if (flags & NX_NONCOALSESCEDMASK) != 0 {
            return false;
        }
        if self
            .ev_globals
            .read_u32(EV_GLOBALS_OFF_DONT_WANT_COALESCE)
            .unwrap_or(0)
            != 0
        {
            return false;
        }
        let head_idx = (self.head as usize) % EV_GLOBALS_RING_CAPACITY;
        let tail_idx = (self.tail as usize) % EV_GLOBALS_RING_CAPACITY;
        let used = (tail_idx + EV_GLOBALS_RING_CAPACITY - head_idx) % EV_GLOBALS_RING_CAPACITY;
        if used == 0 {
            return false;
        }
        if !force_coalesce {
            let moved_mask = self
                .ev_globals
                .read_u32(EV_GLOBALS_OFF_MOVED_MASK)
                .unwrap_or(0);
            if (moved_mask & (1u32 << ev_type)) == 0 && used < 8 {
                return false;
            }
        }
        let prev_idx = (tail_idx + EV_GLOBALS_RING_CAPACITY - 1) % EV_GLOBALS_RING_CAPACITY;
        let prev_off = EV_GLOBALS_HEADER_SIZE + prev_idx * NX_EQ_ELEMENT_SIZE;
        let prev_sema = self.ev_globals.read_i32(prev_off + NX_EQ_OFF_SEMA).unwrap_or(1);
        let prev_type = self
            .ev_globals
            .read_u32(prev_off + NX_EQ_OFF_TYPE)
            .unwrap_or(NX_NULLEVENT);
        let prev_flags = self
            .ev_globals
            .read_u32(prev_off + NX_EQ_OFF_FLAGS)
            .unwrap_or(0);
        if prev_sema != 0 || prev_type != ev_type || prev_flags != flags {
            return false;
        }

        // Update `(x, y)` and `timestamp_ns` (bytes `12..28`) and sum `(dx, dy)` in `data0` in-place.
        self.ev_globals.write_bytes(
            prev_off + NX_EQ_OFF_X,
            &slot_bytes[NX_EQ_OFF_X..NX_EQ_OFF_TIMESTAMP_NS + 8],
        );
        let prev_d0 = self
            .ev_globals
            .read_u64(prev_off + NX_EQ_OFF_DATA0)
            .unwrap_or(0);
        let new_d0 = u64::from_le_bytes([
            slot_bytes[NX_EQ_OFF_DATA0],
            slot_bytes[NX_EQ_OFF_DATA0 + 1],
            slot_bytes[NX_EQ_OFF_DATA0 + 2],
            slot_bytes[NX_EQ_OFF_DATA0 + 3],
            slot_bytes[NX_EQ_OFF_DATA0 + 4],
            slot_bytes[NX_EQ_OFF_DATA0 + 5],
            slot_bytes[NX_EQ_OFF_DATA0 + 6],
            slot_bytes[NX_EQ_OFF_DATA0 + 7],
        ]);
        let sum_dx = ((prev_d0 as u32) as i32).saturating_add((new_d0 as u32) as i32) as u32 as u64;
        let sum_dy = (((prev_d0 >> 32) as u32) as i32)
            .saturating_add(((new_d0 >> 32) as u32) as i32) as u32 as u64;
        self.ev_globals
            .write_u64(prev_off + NX_EQ_OFF_DATA0, sum_dx | (sum_dy << 32));
        self.e_num = self.e_num.wrapping_add(1).max(1);
        self.sync_header();
        true
    }

    pub(super) fn push_nx_raw_slot(&mut self, slot_bytes: [u8; NX_EQ_ELEMENT_SIZE]) {
        self.adopt_ring3_head();
        if self.try_coalesce_tail_move(&slot_bytes, false) {
            self.last_push_coalesced = true;
            return;
        }
        self.push_nx_coalesce_fallback(slot_bytes);
    }

    fn push_nx_coalesce_fallback(&mut self, mut slot_bytes: [u8; NX_EQ_ELEMENT_SIZE]) {
        self.last_push_coalesced = false;
        let idx = (self.tail as usize) % EV_GLOBALS_RING_CAPACITY;
        let next_idx = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as i32;
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        slot_bytes[NX_EQ_OFF_NEXT..NX_EQ_OFF_NEXT + 4].copy_from_slice(&next_idx.to_le_bytes());
        slot_bytes[NX_EQ_OFF_SEMA..NX_EQ_OFF_SEMA + 4].copy_from_slice(&0i32.to_le_bytes());
        self.ev_globals.write_bytes(off, &slot_bytes);
        self.tail = next_idx as u32;
        if self.tail == self.head {
            self.head = ((self.head as usize + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        }
        self.e_num = self.e_num.wrapping_add(1).max(1);
        self.total_enqueued = self.total_enqueued.saturating_add(1);
        self.sync_header();
    }

    pub(super) fn push_nx_event(&mut self, rec: NxEventRecord) {
        self.push_nx_raw_slot(rec.encode());
    }

    /// Enqueues a pointer motion event (`NX_MOUSEMOVED` / `NX_LMOUSEDRAGGED` / `NX_RMOUSEDRAGGED`),
    /// coalescing via `try_coalesce_tail_move` (`prev_sema == 0`, `(dx, dy)` delta accumulation,
    /// `e_num += 1`, and `flags` match) or falling back to a fresh ring slot.
    pub(super) fn push_nx_move_coalesced(&mut self, rec: NxEventRecord) {
        self.adopt_ring3_head();
        let slot_bytes = rec.encode();
        if self.try_coalesce_tail_move(&slot_bytes, true) {
            self.last_push_coalesced = true;
            return;
        }
        self.push_nx_coalesce_fallback(slot_bytes);
    }

    pub(super) fn pop_nx_event(&mut self) -> Option<NxEventRecord> {
        self.adopt_ring3_head();
        if self.head == self.tail {
            return None;
        }
        let idx = (self.head as usize) % EV_GLOBALS_RING_CAPACITY;
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        let mut raw = [0u8; NX_EQ_ELEMENT_SIZE];
        if !self.ev_globals.read_bytes_into(off, &mut raw) {
            return None;
        }
        let rec = NxEventRecord::decode(&raw)?;
        self.head = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        self.sync_header();
        Some(rec)
    }

    pub(super) fn notify_snapshot(&self) -> Vec<(Arc<IpcPort>, u32, u64)> {
        if self.notify_ports.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.notify_ports.len());
        for e in &self.notify_ports {
            if self.last_push_coalesced && e.port.pending_messages() >= 1 {
                wake_iographics_notification_port(&e.port);
                continue;
            }
            out.push((Arc::clone(&e.port), e.notify_type, e.refcon));
        }
        out
    }
}

pub fn register_hid_port_wake_hook(hook: fn(&Arc<IpcPort>)) {
    set_iographics_port_wake_hook(hook);
}

pub(super) fn dispatch_hid_wakeups(ports: Vec<(Arc<IpcPort>, u32, u64)>) {
    if ports.is_empty() {
        return;
    }
    for (port, _ntype, refcon) in ports {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&refcon.to_le_bytes());
        let _ = port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_IOHID_EVENT_NOTIFY_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload,
        });
        wake_iographics_notification_port(&port);
    }
}

/// Coalesced wakeup for continuous hardware pointer motion (`XNU evMsgPending` semantics):
/// enqueues at most one pending `K_IOHID_EVENT_NOTIFY_ID` message per port so rapid mouse sweeps
/// never flood `WindowServer`'s HID event port and starve display compositing until motion stops.
pub(super) fn dispatch_hid_move_wakeups_coalesced(ports: Vec<(Arc<IpcPort>, u32, u64)>) {
    if ports.is_empty() {
        return;
    }
    for (port, _ntype, refcon) in ports {
        if port.pending_messages() == 0 {
            let mut payload = Vec::with_capacity(8);
            payload.extend_from_slice(&refcon.to_le_bytes());
            let _ = port.enqueue_message(MachMessage {
                msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                msgh_id: K_IOHID_EVENT_NOTIFY_ID,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload,
            });
        }
        wake_iographics_notification_port(&port);
    }
}

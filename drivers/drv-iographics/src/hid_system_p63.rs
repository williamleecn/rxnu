#![forbid(unsafe_code)]

//! Linux evdev -> macOS `NXEvent` translation, coalesced tablet `ABS_X`/`ABS_Y` diagonal
//! pointer motion, and `15 ms` deferred pointer-motion wakeup flush on `IoHidSystemService`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::IpcPort;

use super::hid_event_ring::{
    dispatch_hid_move_wakeups_coalesced, dispatch_hid_wakeups, HID_MOVE_NOTIFY_MIN_INTERVAL_NS,
};
use super::IoHidSystemService;
use crate::consts::*;
use crate::hid_keymap::*;

impl IoHidSystemService {
    /// Translates a Linux evdev input tuple into a macOS `NXEvent` in `EvGlobals` and wakes all
    /// registered `IOHIDUserClient` Mach notification ports.
    pub fn post_evdev_event(&self, ev_type: u16, code: u16, value: i32, timestamp_ns: u64) {
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.write();
            if !st.events_enabled {
                return;
            }
            let maybe_rec = match ev_type {
                EV_KEY => match code {
                    BTN_LEFT | BTN_RIGHT => {
                        let is_right = code == BTN_RIGHT;
                        let bit = if is_right { 2u32 } else { 1u32 };
                        let down = value != 0;
                        let was_down = (st.buttons & bit) != 0;
                        if down {
                            st.buttons |= bit;
                        } else {
                            st.buttons &= !bit;
                        }
                        let (ev_num, click_count) = st.record_mouse_button_click(
                            code,
                            is_right,
                            down,
                            was_down,
                            timestamp_ns,
                        );
                        let (data0, data1) = encode_nx_mouse_button_data(
                            ev_num,
                            click_count,
                            down,
                            u8::from(is_right),
                        );
                        let ev_type = match (is_right, down) {
                            (false, true) => NX_LMOUSEDOWN,
                            (false, false) => NX_LMOUSEUP,
                            (true, true) => NX_RMOUSEDOWN,
                            (true, false) => NX_RMOUSEUP,
                        };
                        Some(NxEventRecord {
                            ev_type,
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0,
                            data1,
                            ..NxEventRecord::default()
                        })
                    }
                    BTN_MIDDLE => {
                        if value != 0 {
                            st.buttons |= 4;
                        } else {
                            st.buttons &= !4;
                        }
                        Some(NxEventRecord {
                            ev_type: NX_SYSDEFINED,
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: code as u64,
                            data1: value as u64,
                            ..NxEventRecord::default()
                        })
                    }
                    _ => {
                        let mac_key = evdev_to_mac_keycode(code);
                        let mod_down = if code == 58 { value == 1 } else { value != 0 };
                        if code == 58 && value == 2 {
                            None
                        } else if let Some(next_mods) =
                            update_modifiers_for_evdev(st.modifiers, code, mod_down)
                        {
                            if next_mods != st.modifiers {
                                st.click_count = 0;
                            }
                            st.modifiers = next_mods;
                            Some(NxEventRecord {
                                ev_type: NX_FLAGSCHANGED,
                                x: st.cursor_x,
                                y: st.cursor_y,
                                timestamp_ns,
                                flags: st.modifiers,
                                window: 0,
                                data0: 0,
                                data1: mac_key as u64,
                                keyboard_type: K_KEYBOARD_ANSI,
                                uni_char_count: 0,
                                uni_chars: [0; NX_EQ_MAX_UNI_CHARS],
                                ..NxEventRecord::default()
                            })
                        } else {
                            let repeat = u64::from(value == 2);
                            let flags = st.modifiers | mac_keycode_extra_flags(mac_key);
                            let (orig_ch, ch, uni_cnt, uni_chars) = if mac_key <= 0xFE {
                                if let Some((orig_c, cur_c, utf16)) =
                                    translate_us_ansi(mac_key as u8, flags)
                                {
                                    let mut u = [0u16; NX_EQ_MAX_UNI_CHARS];
                                    u[0] = utf16;
                                    (orig_c, cur_c, 1u16, u)
                                } else {
                                    (0u8, 0u8, 0u16, [0u16; NX_EQ_MAX_UNI_CHARS])
                                }
                            } else {
                                (0u8, 0u8, 0u16, [0u16; NX_EQ_MAX_UNI_CHARS])
                            };
                            let data0 = (uni_cnt as u64) | (repeat << 16) | ((ch as u64) << 48);
                            let data1 = (mac_key as u64) | ((orig_ch as u64) << 16);
                            Some(NxEventRecord {
                                ev_type: if value != 0 { NX_KEYDOWN } else { NX_KEYUP },
                                x: st.cursor_x,
                                y: st.cursor_y,
                                timestamp_ns,
                                flags,
                                window: 0,
                                data0,
                                data1,
                                keyboard_type: K_KEYBOARD_ANSI,
                                uni_char_count: uni_cnt,
                                uni_chars,
                                ..NxEventRecord::default()
                            })
                        }
                    }
                },
                EV_REL => match code {
                    REL_X => {
                        let prev_x = st.cursor_x;
                        st.cursor_x = st.cursor_x.saturating_add(value);
                        st.clamp_cursor();
                        st.cancel_click_if_moved_out_of_space();
                        let dx = st.cursor_x.saturating_sub(prev_x);
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: (dx as u32) as u64,
                            data1: 0,
                            ..NxEventRecord::default()
                        })
                    }
                    REL_Y => {
                        let prev_y = st.cursor_y;
                        st.cursor_y = st.cursor_y.saturating_add(value);
                        st.clamp_cursor();
                        st.cancel_click_if_moved_out_of_space();
                        let dy = st.cursor_y.saturating_sub(prev_y);
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: ((dy as u32) as u64) << 32,
                            data1: 0,
                            ..NxEventRecord::default()
                        })
                    }
                    REL_WHEEL => {
                        let (delta1, fixed1, point1) =
                            st.compute_symmetric_scroll_deltas(value, timestamp_ns);
                        let (data0, data1) = encode_nx_scroll_wheel_data(delta1, 0, fixed1, 0);
                        Some(NxEventRecord {
                            ev_type: NX_SCROLLWHEEL,
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0,
                            data1,
                            scroll_point_delta1: point1,
                            ..NxEventRecord::default()
                        })
                    }
                    REL_HWHEEL => {
                        let (delta2, fixed2, point2) =
                            st.compute_symmetric_scroll_deltas(value, timestamp_ns);
                        let (data0, data1) = encode_nx_scroll_wheel_data(0, delta2, 0, fixed2);
                        Some(NxEventRecord {
                            ev_type: NX_SCROLLWHEEL,
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0,
                            data1,
                            scroll_point_delta2: point2,
                            ..NxEventRecord::default()
                        })
                    }
                    _ => None,
                },
                EV_ABS => match code {
                    ABS_X => {
                        let prev_x = st.cursor_x;
                        let span = ((st.bounds.maxx as i64) - (st.bounds.minx as i64)).max(1);
                        let scaled =
                            ((value.clamp(0, st.abs_max_x) as i64) * span) / (st.abs_max_x as i64);
                        st.cursor_x = (st.bounds.minx as i32).saturating_add(scaled as i32);
                        st.clamp_cursor();
                        st.cancel_click_if_moved_out_of_space();
                        let dx = st.cursor_x.saturating_sub(prev_x);
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: (dx as u32) as u64,
                            data1: 0,
                            ..NxEventRecord::default()
                        })
                    }
                    ABS_Y => {
                        let prev_y = st.cursor_y;
                        let span = ((st.bounds.maxy as i64) - (st.bounds.miny as i64)).max(1);
                        let scaled =
                            ((value.clamp(0, st.abs_max_y) as i64) * span) / (st.abs_max_y as i64);
                        st.cursor_y = (st.bounds.miny as i32).saturating_add(scaled as i32);
                        st.clamp_cursor();
                        st.cancel_click_if_moved_out_of_space();
                        let dy = st.cursor_y.saturating_sub(prev_y);
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: ((dy as u32) as u64) << 32,
                            data1: 0,
                            ..NxEventRecord::default()
                        })
                    }
                    _ => None,
                },
                EV_SYN | _ => None,
            };

            if let Some(rec) = maybe_rec {
                st.push_nx_event(rec);
                st.pending_move_notify = false;
                if matches!(ev_type, EV_KEY) {
                    st.last_move_notify_ns = 0;
                }
                crate::framebuffer::notify_display_activity();
                st.notify_snapshot()
            } else {
                Vec::new()
            }
        };

        dispatch_hid_wakeups(ports_to_notify);
    }

    /// Atomically applies a coalesced `(abs_x, abs_y)` tablet move from a single VirtIO-Input
    /// hardware poll batch, emitting at most one diagonal `NX_MOUSEMOVED` (coalesced into any
    /// unread tail motion slot) instead of two staircase X-then-Y wakeups.
    pub fn post_evdev_abs_xy(
        &self,
        abs_x: Option<i32>,
        abs_y: Option<i32>,
        timestamp_ns: u64,
    ) {
        if abs_x.is_none() && abs_y.is_none() {
            return;
        }
        let (ports_to_notify, adopted_bounds): (Vec<(Arc<IpcPort>, u32, u64)>, Option<(u32, u32)>) =
        {
            let mut st = self.core.state.write();
            if !st.events_enabled {
                return;
            }
            let adopted = st.adopt_ring3_work_bounds();
            let prev_x = st.cursor_x;
            let prev_y = st.cursor_y;
            if let Some(vx) = abs_x {
                let span = ((st.bounds.maxx as i64) - (st.bounds.minx as i64)).max(1);
                let scaled = ((vx.clamp(0, st.abs_max_x) as i64) * span) / (st.abs_max_x as i64);
                st.cursor_x = (st.bounds.minx as i32).saturating_add(scaled as i32);
            }
            if let Some(vy) = abs_y {
                let span = ((st.bounds.maxy as i64) - (st.bounds.miny as i64)).max(1);
                let scaled = ((vy.clamp(0, st.abs_max_y) as i64) * span) / (st.abs_max_y as i64);
                st.cursor_y = (st.bounds.miny as i32).saturating_add(scaled as i32);
            }
            st.clamp_cursor();
            st.cancel_click_if_moved_out_of_space();
            let dx = st.cursor_x.saturating_sub(prev_x);
            let dy = st.cursor_y.saturating_sub(prev_y);
            let rec = NxEventRecord {
                ev_type: st.move_event_type(),
                x: st.cursor_x,
                y: st.cursor_y,
                timestamp_ns,
                flags: st.modifiers,
                window: 0,
                data0: ((dx as u32) as u64) | (((dy as u32) as u64) << 32),
                data1: 0,
                ..NxEventRecord::default()
            };
            st.push_nx_move_coalesced(rec);
            crate::framebuffer::notify_display_activity();
            let due = st.last_move_notify_ns == 0
                || timestamp_ns < st.last_move_notify_ns
                || timestamp_ns
                    >= st
                        .last_move_notify_ns
                        .saturating_add(HID_MOVE_NOTIFY_MIN_INTERVAL_NS);
            let ports = if due {
                st.last_move_notify_ns = timestamp_ns.max(1);
                st.pending_move_notify = false;
                st.notify_snapshot()
            } else {
                st.pending_move_notify = true;
                Vec::new()
            };
            (ports, adopted)
        };
        if let Some((bw, bh)) = adopted_bounds {
            crate::framebuffer::notify_hid_queue_bounds_changed(bw, bh);
        }
        if !ports_to_notify.is_empty() {
            dispatch_hid_move_wakeups_coalesced(ports_to_notify);
        }
    }

    /// Flushes any deferred coalesced pointer-motion Mach notification once the `15 ms` pacing
    /// window has elapsed so the final resting coordinate at the end of a mouse sweep is never
    /// left undelivered.
    pub fn flush_deferred_move_notify(&self, now_ns: u64) -> bool {
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.write();
            if !st.pending_move_notify || !st.events_enabled {
                return false;
            }
            if now_ns >= st.last_move_notify_ns
                && now_ns
                    < st
                        .last_move_notify_ns
                        .saturating_add(HID_MOVE_NOTIFY_MIN_INTERVAL_NS)
            {
                return false;
            }
            st.last_move_notify_ns = now_ns.max(1);
            st.pending_move_notify = false;
            st.notify_snapshot()
        };
        if ports_to_notify.is_empty() {
            return false;
        }
        dispatch_hid_move_wakeups_coalesced(ports_to_notify);
        true
    }
}

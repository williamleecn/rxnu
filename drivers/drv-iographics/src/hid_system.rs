//! macOS 15.2 `IOHIDSystem`, `EvOffsets` + `EvGlobals` shared event ring, Linux evdev -> `NXEvent`
//! translation, `IOHIDParamUserClient` (`type 0`), `IOHIDUserClient` (`type 1`, selectors `0..=14`),
//! and `IOHIDEventSystemUserClient` (`type 3`).

#[path = "hid_event_ring.rs"]
mod hid_event_ring;
#[path = "hid_user_clients.rs"]
mod hid_user_clients;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use self::hid_event_ring::{
    dispatch_hid_move_wakeups_coalesced, dispatch_hid_wakeups, HidState,
    HID_MOVE_NOTIFY_MIN_INTERVAL_NS,
};
pub use self::hid_event_ring::register_hid_port_wake_hook;
pub use self::hid_user_clients::{IoHidParamUserClient, IoHidUserClient};
use crate::consts::*;
pub use crate::hid_keymap::*;
use crate::wire::IoGBounds;

struct HidCore {
    self_entry: IrqSpinLock<Weak<RegistryEntry>>,
    next_client_id: AtomicU64,
    state: IrqSpinLock<HidState>,
}

impl HidCore {
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.self_entry.lock().upgrade()
    }
}

/// Canonical singleton `IOHIDSystem` service translating evdev input into `EvGlobals` `NXEvent`s.
pub struct IoHidSystemService {
    core: Arc<HidCore>,
}

impl IoHidSystemService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(HidCore {
                self_entry: IrqSpinLock::new(Weak::new()),
                next_client_id: AtomicU64::new(1),
                state: IrqSpinLock::new(HidState::new()),
            }),
        })
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.lock() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    pub fn set_cursor_bounds(&self, bounds: IoGBounds) {
        let mut st = self.core.state.lock();
        st.adopt_ring3_head();
        st.bounds = bounds;
        st.clamp_cursor();
        st.sync_header();
    }

    pub fn set_abs_range(&self, max_x: i32, max_y: i32) {
        let mut st = self.core.state.lock();
        st.abs_max_x = max_x.max(1);
        st.abs_max_y = max_y.max(1);
    }

    pub fn snapshot_ev_globals_bytes(&self) -> Vec<u8> {
        self.core.state.lock().ev_globals.snapshot_vec()
    }

    pub fn read_ring_event(&self, index: usize) -> Option<NxEventRecord> {
        if index >= EV_GLOBALS_RING_CAPACITY {
            return None;
        }
        let st = self.core.state.lock();
        let off = EV_GLOBALS_HEADER_SIZE + index * NX_EQ_ELEMENT_SIZE;
        let raw = st.ev_globals.read_bytes_vec(off, NX_EQ_ELEMENT_SIZE)?;
        NxEventRecord::decode(&raw)
    }

    pub fn pop_event(&self) -> Option<NxEventRecord> {
        self.core.state.lock().pop_nx_event()
    }

    pub fn event_counts(&self) -> (u32, u32, u64) {
        let mut st = self.core.state.lock();
        st.adopt_ring3_head();
        (st.head, st.tail, st.total_enqueued)
    }

    /// Translates a Linux evdev input tuple into a macOS `NXEvent` in `EvGlobals` and wakes all
    /// registered `IOHIDUserClient` Mach notification ports.
    pub fn post_evdev_event(&self, ev_type: u16, code: u16, value: i32, timestamp_ns: u64) {
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.lock();
            if !st.events_enabled {
                return;
            }
            let maybe_rec = match ev_type {
                EV_KEY => match code {
                    BTN_LEFT | BTN_RIGHT => {
                        let is_right = code == BTN_RIGHT;
                        let bit = if is_right { 2u32 } else { 1u32 };
                        let down = value != 0;
                        if down {
                            st.buttons |= bit;
                            st.mouse_event_num = (st.mouse_event_num % 32767) + 1;
                        } else {
                            st.buttons &= !bit;
                        }
                        let ev_num = st.mouse_event_num.max(1);
                        let (data0, data1) =
                            encode_nx_mouse_button_data(ev_num, 1, down, u8::from(is_right));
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
                            let data0 =
                                (uni_cnt as u64) | (repeat << 16) | ((ch as u64) << 48);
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
                            })
                        }
                    }
                },
                EV_REL => match code {
                    REL_X => {
                        let prev_x = st.cursor_x;
                        st.cursor_x = st.cursor_x.saturating_add(value);
                        st.clamp_cursor();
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
                    REL_WHEEL => Some(NxEventRecord {
                        ev_type: NX_SCROLLWHEEL,
                        x: st.cursor_x,
                        y: st.cursor_y,
                        timestamp_ns,
                        flags: st.modifiers,
                        window: 0,
                        data0: (value as i64) as u64,
                        data1: 0,
                        ..NxEventRecord::default()
                    }),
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
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.lock();
            if !st.events_enabled {
                return;
            }
            let prev_x = st.cursor_x;
            let prev_y = st.cursor_y;
            if let Some(vx) = abs_x {
                let span = ((st.bounds.maxx as i64) - (st.bounds.minx as i64)).max(1);
                let scaled =
                    ((vx.clamp(0, st.abs_max_x) as i64) * span) / (st.abs_max_x as i64);
                st.cursor_x = (st.bounds.minx as i32).saturating_add(scaled as i32);
            }
            if let Some(vy) = abs_y {
                let span = ((st.bounds.maxy as i64) - (st.bounds.miny as i64)).max(1);
                let scaled =
                    ((vy.clamp(0, st.abs_max_y) as i64) * span) / (st.abs_max_y as i64);
                st.cursor_y = (st.bounds.miny as i32).saturating_add(scaled as i32);
            }
            st.clamp_cursor();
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
            let due = st.last_move_notify_ns == 0
                || timestamp_ns < st.last_move_notify_ns
                || timestamp_ns
                    >= st
                        .last_move_notify_ns
                        .saturating_add(HID_MOVE_NOTIFY_MIN_INTERVAL_NS);
            if due {
                st.last_move_notify_ns = timestamp_ns.max(1);
                st.pending_move_notify = false;
                st.notify_snapshot()
            } else {
                st.pending_move_notify = true;
                Vec::new()
            }
        };
        if !ports_to_notify.is_empty() {
            dispatch_hid_move_wakeups_coalesced(ports_to_notify);
        }
    }

    /// Flushes any deferred coalesced pointer-motion Mach notification once the `15 ms` pacing
    /// window has elapsed so the final resting coordinate at the end of a mouse sweep is never
    /// left undelivered.
    pub fn flush_deferred_move_notify(&self, now_ns: u64) -> bool {
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.lock();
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

impl ServiceInstance for IoHidSystemService {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let st = self.core.state.lock();
        out.insert("IOName", OsValue::string("IOHIDSystem"));
        out.insert(
            "IOUserClientClass",
            OsValue::string("IOHIDParamUserClient"),
        );
        out.insert(
            "HIDEventQueueCapacity",
            OsValue::u32(EV_GLOBALS_RING_CAPACITY as u32),
        );
        out.insert(
            "HIDParameters",
            OsValue::Dict(st.params.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
        );
        for (k, v) in &st.params {
            out.insert(k.as_str(), v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut st = self.core.state.lock();
        for (k, v) in entries {
            st.params.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        match connect_type {
            K_IOHID_PARAM_CONNECT_TYPE => Ok(Arc::new(IoHidParamUserClient {
                core: Arc::clone(&self.core),
            })),
            K_IOHID_SERVER_CONNECT_TYPE => Ok(Arc::new(IoHidUserClient {
                core: Arc::clone(&self.core),
                client_id: self.core.next_client_id.fetch_add(1, Ordering::Relaxed),
                class_name: "IOHIDUserClient",
            })),
            K_IOHID_QUEUE_CONNECT_TYPE | K_IOHID_EVENT_SYSTEM_CONNECT_TYPE => {
                Ok(Arc::new(IoHidUserClient {
                    core: Arc::clone(&self.core),
                    client_id: self.core.next_client_id.fetch_add(1, Ordering::Relaxed),
                    class_name: "IOHIDEventSystemUserClient",
                }))
            }
            _ => Err(KernReturn::IoBadArgument),
        }
    }
}

/// Publishes the singleton `IOHIDSystem` node under `/IOResources` (`IOService:/IOResources/IOHIDSystem`).
pub fn publish_hid_system(registry: &Arc<IoRegistry>) -> (Arc<IoHidSystemService>, Arc<RegistryEntry>) {
    let svc = IoHidSystemService::new();
    let entry = registry.io_resources_entry().publish_named_child(
        "IOHIDSystem",
        "com.apple.iokit.IOHIDSystem",
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    svc.bind_entry(&entry);
    registry.publish_resource("IOHIDSystem");
    (svc, entry)
}

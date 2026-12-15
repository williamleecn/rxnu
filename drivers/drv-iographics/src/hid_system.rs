//! macOS 15.2 `IOHIDSystem`, `EvOffsets` + `EvGlobals` shared event ring, Linux evdev -> `NXEvent`
//! translation, `IOHIDParamUserClient` (`type 0`), `IOHIDUserClient` (`type 1`, selectors `0..=14`),
//! and `IOHIDEventSystemUserClient` (`type 3`).

#[path = "hid_event_ring.rs"]
mod hid_event_ring;

use alloc::string::ToString;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{
    CountSpec, IoRegistry, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use self::hid_event_ring::{
    dispatch_hid_move_wakeups_coalesced, dispatch_hid_wakeups, HidNotifyEntry, HidState,
    HID_MOVE_NOTIFY_MIN_INTERVAL_NS,
};
pub use self::hid_event_ring::register_hid_port_wake_hook;
use crate::consts::*;
pub use crate::hid_keymap::*;
use crate::wire::IoGBounds;

const fn hid_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    }
}

static HID_USER_METHODS: [MethodSpec; 15] = [
    hid_method(K_IOHID_UC_EXT_CREATE_SHMEM),
    hid_method(K_IOHID_UC_EXT_SET_EVENTS_ENABLE),
    hid_method(K_IOHID_UC_EXT_SET_CURSOR_ENABLE),
    hid_method(K_IOHID_UC_EXT_POST_EVENT),
    hid_method(K_IOHID_UC_EXT_SET_FIXED_MOUSE_LOCATION),
    hid_method(K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM),
    hid_method(K_IOHID_UC_EXT_SET_MOUSE_LOCATION),
    hid_method(K_IOHID_UC_EXT_REGISTER_VIRTUAL_DISPLAY),
    hid_method(K_IOHID_UC_EXT_UNREGISTER_VIRTUAL_DISPLAY),
    hid_method(K_IOHID_UC_EXT_SET_VIRTUAL_DISPLAY_BOUNDS),
    hid_method(K_IOHID_UC_EXT_GET_ACTIVITY_STATE),
    hid_method(K_IOHID_UC_EXT_OPEN),
    hid_method(K_IOHID_UC_EXT_SET_ONSCREEN_CURSOR_BOUNDS),
    hid_method(K_IOHID_UC_EXT_CLOSE),
    hid_method(K_IOHID_UC_POP_EVENT),
];

static HID_PARAM_METHODS: [MethodSpec; 2] = [
    hid_method(K_IOHID_PARAM_GET),
    hid_method(K_IOHID_PARAM_SET),
];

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

fn io_hid_post_event(
    st: &mut HidState,
    args: &MethodArgs<'_>,
) -> Result<Vec<(Arc<IpcPort>, u32, u64)>, KernReturn> {
    if let Some((slot, nx, ny, set_cur)) = build_iohid_post_event_slot(
        args.struct_in,
        st.cursor_x,
        st.cursor_y,
        st.modifiers,
        monotonic_ns(),
    ) {
        if set_cur {
            st.cursor_x = nx;
            st.cursor_y = ny;
            st.clamp_cursor();
        }
        if let Some(global_flags) = iohid_post_event_global_flags(args.struct_in) {
            st.modifiers = global_flags;
        }
        st.push_nx_raw_slot(slot);
        return Ok(st.notify_snapshot());
    }

    let rec = if args.struct_in.len() >= NX_EQ_ELEMENT_SIZE {
        NxEventRecord::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?
    } else if !args.scalars_in.is_empty() {
        let ev_t = args.scalars_in[0] as u32;
        let x = args
            .scalars_in
            .get(1)
            .map(|&v| v as i32)
            .unwrap_or(st.cursor_x);
        let y = args
            .scalars_in
            .get(2)
            .map(|&v| v as i32)
            .unwrap_or(st.cursor_y);
        let fl = args
            .scalars_in
            .get(3)
            .map(|&v| v as u32)
            .unwrap_or(st.modifiers);
        let d0 = args.scalars_in.get(4).copied().unwrap_or(0);
        let d1 = args.scalars_in.get(5).copied().unwrap_or(0);
        st.cursor_x = x;
        st.cursor_y = y;
        st.clamp_cursor();
        NxEventRecord {
            ev_type: ev_t,
            x: st.cursor_x,
            y: st.cursor_y,
            timestamp_ns: monotonic_ns(),
            flags: fl,
            window: 0,
            data0: d0,
            data1: d1,
            ..NxEventRecord::default()
        }
    } else {
        return Err(KernReturn::IoBadArgument);
    };
    st.push_nx_event(rec);
    Ok(st.notify_snapshot())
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

/// Connect type `0` (`kIOHIDServerConnectType`) & `3` (`kIOHIDEventSystemConnectType`):
/// `IOHIDUserClient` mapping `EvGlobals` (`kIOHIDGlobalMemory = 0`) and implementing selectors `0..=14`.
pub struct IoHidUserClient {
    core: Arc<HidCore>,
    client_id: u64,
    class_name: &'static str,
}

impl UserClient for IoHidUserClient {
    fn client_class_name(&self) -> &'static str {
        self.class_name
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &HID_USER_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let mut ports_to_wake = Vec::new();
        {
            let mut st = self.core.state.lock();
            match selector {
                K_IOHID_UC_EXT_OPEN => {
                    st.server_opened = true;
                }
                K_IOHID_UC_EXT_CLOSE => {
                    st.server_opened = false;
                }
                K_IOHID_UC_EXT_CREATE_SHMEM => {
                    st.server_opened = true;
                    if let Some(&ver) = args.scalars_in.first() {
                        if ver != 0 {
                            st.shmem_version = ver as u32;
                        }
                        st.adopt_ring3_head();
                        st.sync_header();
                    } else {
                        st.adopt_ring3_head();
                        st.sync_header();
                        args.scalars_out.push(st.ev_globals.len() as u64);
                        args.scalars_out.push(EV_GLOBALS_RING_CAPACITY as u64);
                        args.scalars_out.push(EV_GLOBALS_HEADER_SIZE as u64);
                    }
                }
                K_IOHID_UC_EXT_SET_EVENTS_ENABLE => {
                    st.events_enabled = args.scalars_in.first().copied().unwrap_or(1) != 0;
                }
                K_IOHID_UC_EXT_SET_CURSOR_ENABLE => {
                    st.cursor_enabled = args.scalars_in.first().copied().unwrap_or(1) != 0;
                }
                K_IOHID_UC_EXT_POST_EVENT => {
                    ports_to_wake = io_hid_post_event(&mut st, args)?;
                }
                K_IOHID_UC_EXT_SET_MOUSE_LOCATION => {
                    st.adopt_ring3_head();
                    if args.struct_in.len() >= IO_GBOUNDS_SIZE {
                        let b = IoGBounds::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?;
                        if b.maxx > b.minx && b.maxy > b.miny {
                            st.bounds = b;
                        }
                    } else if args.scalars_in.len() >= 4 {
                        let b = IoGBounds {
                            minx: args.scalars_in[0] as i16,
                            maxx: args.scalars_in[1] as i16,
                            miny: args.scalars_in[2] as i16,
                            maxy: args.scalars_in[3] as i16,
                        };
                        if b.maxx > b.minx && b.maxy > b.miny {
                            st.bounds = b;
                        }
                    } else if args.struct_in.len() == 4 {
                        st.cursor_x = i16::from_le_bytes([args.struct_in[0], args.struct_in[1]]) as i32;
                        st.cursor_y = i16::from_le_bytes([args.struct_in[2], args.struct_in[3]]) as i32;
                    } else if args.scalars_in.len() >= 2 {
                        if args.scalars_in[0] > 4 {
                            st.cursor_x = args.scalars_in[0] as i32;
                            st.cursor_y = args.scalars_in[1] as i32;
                        }
                    } else {
                        return Err(KernReturn::IoBadArgument);
                    }
                    st.clamp_cursor();
                    st.sync_header();
                }
                K_IOHID_UC_EXT_SET_FIXED_MOUSE_LOCATION => {
                    if args.struct_in.len() >= 24 {
                        st.cursor_x = i32::from_le_bytes([args.struct_in[16], args.struct_in[17], args.struct_in[18], args.struct_in[19]]) >> 16;
                        st.cursor_y = i32::from_le_bytes([args.struct_in[20], args.struct_in[21], args.struct_in[22], args.struct_in[23]]) >> 16;
                    } else if args.struct_in.len() >= 8 {
                        st.cursor_x = i32::from_le_bytes([args.struct_in[0], args.struct_in[1], args.struct_in[2], args.struct_in[3]]) >> 16;
                        st.cursor_y = i32::from_le_bytes([args.struct_in[4], args.struct_in[5], args.struct_in[6], args.struct_in[7]]) >> 16;
                    } else if args.scalars_in.len() >= 2 {
                        st.cursor_x = args.scalars_in[0] as i32;
                        st.cursor_y = args.scalars_in[1] as i32;
                    }
                    st.clamp_cursor();
                    st.sync_header();
                }
                K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM => {
                    st.adopt_ring3_head();
                    if args.scalars_in.is_empty() {
                        args.scalars_out.push(st.head as u64);
                        args.scalars_out.push(st.tail as u64);
                        args.scalars_out.push(st.modifiers as u64);
                        args.scalars_out.push(st.buttons as u64);
                        args.scalars_out.push(st.cursor_x as u32 as u64);
                        args.scalars_out.push(st.cursor_y as u32 as u64);
                        args.scalars_out.push(st.total_enqueued);
                    } else {
                        args.scalars_out.push(0);
                    }
                }
                K_IOHID_UC_EXT_REGISTER_VIRTUAL_DISPLAY | K_IOHID_UC_EXT_GET_ACTIVITY_STATE => {
                    args.scalars_out.push(1);
                }
                K_IOHID_UC_EXT_UNREGISTER_VIRTUAL_DISPLAY | K_IOHID_UC_EXT_SET_VIRTUAL_DISPLAY_BOUNDS => {}
                K_IOHID_UC_EXT_SET_ONSCREEN_CURSOR_BOUNDS => {
                    if args.struct_in.len() >= 12 {
                        st.cursor_x = i16::from_le_bytes([args.struct_in[0], args.struct_in[1]]) as i32;
                        st.cursor_y = i16::from_le_bytes([args.struct_in[2], args.struct_in[3]]) as i32;
                        let b = IoGBounds {
                            minx: i16::from_le_bytes([args.struct_in[4], args.struct_in[5]]),
                            miny: i16::from_le_bytes([args.struct_in[6], args.struct_in[7]]),
                            maxx: i16::from_le_bytes([args.struct_in[8], args.struct_in[9]]),
                            maxy: i16::from_le_bytes([args.struct_in[10], args.struct_in[11]]),
                        };
                        if b.maxx > b.minx && b.maxy > b.miny {
                            st.bounds = b;
                        }
                        st.clamp_cursor();
                        st.sync_header();
                    } else if args.struct_in.len() >= IO_GBOUNDS_SIZE {
                        if let Some(b) = IoGBounds::decode(args.struct_in) {
                            if b.maxx > b.minx && b.maxy > b.miny {
                                st.bounds = b;
                            }
                            st.clamp_cursor();
                            st.sync_header();
                        }
                    }
                }
                K_IOHID_UC_POP_EVENT => {
                    if let Some(rec) = st.pop_nx_event() {
                        args.scalars_out.push(1);
                        args.struct_out.extend_from_slice(&rec.encode());
                    } else {
                        args.scalars_out.push(0);
                    }
                }
                _ => return Err(KernReturn::IoUnsupported),
            }
        }
        if !ports_to_wake.is_empty() {
            dispatch_hid_wakeups(ports_to_wake);
        }
        Ok(())
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type != K_IOHID_GLOBAL_MEMORY {
            return Err(KernReturn::IoUnsupported);
        }
        let frames = self.core.state.lock().ev_globals.phys_frames();
        Ok(SharedMemGrant::new(frames, true))
    }

    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        let mut st = self.core.state.lock();
        st.notify_ports.retain(|e| e.client_id != self.client_id);
        st.notify_ports.push(HidNotifyEntry {
            client_id: self.client_id,
            notify_type,
            port,
            refcon,
        });
        Ok(())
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

    fn client_close(&self) {
        self.core
            .state
            .lock()
            .notify_ports
            .retain(|e| e.client_id != self.client_id);
    }
}

/// Connect type `1` (`kIOHIDParamConnectType`): `IOHIDParamUserClient` for HID parameter read/write.
pub struct IoHidParamUserClient {
    core: Arc<HidCore>,
}

impl UserClient for IoHidParamUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOHIDParamUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &HID_PARAM_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let key_bytes = match args.struct_in.iter().position(|&b| b == 0) {
            Some(pos) => &args.struct_in[..pos],
            None => args.struct_in,
        };
        let key = core::str::from_utf8(key_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        if key.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }

        match selector {
            K_IOHID_PARAM_GET => {
                let st = self.core.state.lock();
                let val = st.params.get(key).ok_or(KernReturn::IoNotFound)?;
                match val {
                    OsValue::Number { value, .. } => {
                        args.scalars_out.push(*value);
                        args.struct_out.extend_from_slice(&value.to_le_bytes());
                    }
                    OsValue::Bool(b) => {
                        args.scalars_out.push(u64::from(*b));
                        args.struct_out.push(u8::from(*b));
                    }
                    OsValue::Str(s) | OsValue::Symbol(s) => {
                        args.struct_out.extend_from_slice(s.as_bytes());
                    }
                    OsValue::Data(d) => {
                        args.struct_out.extend_from_slice(d);
                    }
                    _ => return Err(KernReturn::IoUnsupported),
                }
                Ok(())
            }
            K_IOHID_PARAM_SET => {
                let val = args
                    .scalars_in
                    .first()
                    .copied()
                    .ok_or(KernReturn::IoBadArgument)?;
                self.core
                    .state
                    .lock()
                    .params
                    .insert(key.to_string(), OsValue::u64(val));
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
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

//! macOS 15.2 `IOHIDSystem`, `EvOffsets` + `EvGlobals` shared event ring, Linux evdev -> `NXEvent`
//! translation, `IOHIDParamUserClient` (`type 0`), `IOHIDUserClient` (`type 1`, selectors `0..=8`),
//! and `IOHIDEventSystemUserClient` (`type 3`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{
    CountSpec, IoRegistry, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
pub use crate::hid_keymap::*;
use crate::wire::{IoGBounds, SharedPageBuffer};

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

struct HidNotifyEntry {
    client_id: u64,
    notify_type: u32,
    port: Arc<IpcPort>,
    refcon: u64,
}

struct HidState {
    ev_globals: SharedPageBuffer,
    shmem_version: u32,
    server_opened: bool,
    events_enabled: bool,
    cursor_enabled: bool,
    e_num: u32,
    mouse_event_num: u16,
    head: u32,
    tail: u32,
    modifiers: u32,
    buttons: u32,
    cursor_x: i32,
    cursor_y: i32,
    bounds: IoGBounds,
    abs_max_x: i32,
    abs_max_y: i32,
    total_enqueued: u64,
    notify_ports: Vec<HidNotifyEntry>,
    params: BTreeMap<String, OsValue>,
}

impl HidState {
    fn new() -> Self {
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
            head: 0,
            tail: 0,
            modifiers: 0,
            buttons: 0,
            cursor_x: 0,
            cursor_y: 0,
            bounds,
            abs_max_x: HID_DEFAULT_ABS_MAX,
            abs_max_y: HID_DEFAULT_ABS_MAX,
            total_enqueued: 0,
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
    fn adopt_ring3_head(&mut self) {
        if let Some(shared_head) = self.ev_globals.read_u32(EV_GLOBALS_OFF_EVENT_HEAD) {
            if (shared_head as usize) < EV_GLOBALS_RING_CAPACITY {
                self.head = shared_head;
            }
        }
    }

    fn sync_header(&mut self) {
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
        self.ev_globals.write_bytes(EV_GLOBALS_OFF_WORK_BOUNDS, &self.bounds.encode());
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MINX, self.bounds.minx);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MAXX, self.bounds.maxx);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MINY, self.bounds.miny);
        self.ev_globals.write_i16(EV_GLOBALS_OFF_BOUNDS_MAXY, self.bounds.maxy);
        self.ev_globals.write_u64(EV_GLOBALS_OFF_TOTAL_ENQUEUED, self.total_enqueued);
    }

    fn clamp_cursor(&mut self) {
        let min_x = self.bounds.minx as i32;
        let max_x = ((self.bounds.maxx as i32) - 1).max(min_x);
        let min_y = self.bounds.miny as i32;
        let max_y = ((self.bounds.maxy as i32) - 1).max(min_y);
        self.cursor_x = self.cursor_x.clamp(min_x, max_x);
        self.cursor_y = self.cursor_y.clamp(min_y, max_y);
    }

    fn move_event_type(&self) -> u32 {
        if (self.buttons & 1) != 0 {
            NX_LMOUSEDRAGGED
        } else if (self.buttons & 2) != 0 {
            NX_RMOUSEDRAGGED
        } else {
            NX_MOUSEMOVED
        }
    }

    fn push_nx_raw_slot(&mut self, mut slot_bytes: [u8; NX_EQ_ELEMENT_SIZE]) {
        self.adopt_ring3_head();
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

    fn push_nx_event(&mut self, rec: NxEventRecord) {
        self.push_nx_raw_slot(rec.encode());
    }

    fn pop_nx_event(&mut self) -> Option<NxEventRecord> {
        self.adopt_ring3_head();
        if self.head == self.tail {
            return None;
        }
        let idx = (self.head as usize) % EV_GLOBALS_RING_CAPACITY;
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        let raw = self.ev_globals.read_bytes_vec(off, NX_EQ_ELEMENT_SIZE)?;
        let rec = NxEventRecord::decode(&raw)?;
        self.head = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        self.sync_header();
        Some(rec)
    }

    fn notify_snapshot(&self) -> Vec<(Arc<IpcPort>, u32, u64)> {
        self.notify_ports
            .iter()
            .map(|e| (Arc::clone(&e.port), e.notify_type, e.refcon))
            .collect()
    }

}

static HID_PORT_WAKE_HOOK: IrqSpinLock<Option<fn(&Arc<IpcPort>)>> = IrqSpinLock::new(None);

pub fn register_hid_port_wake_hook(hook: fn(&Arc<IpcPort>)) {
    *HID_PORT_WAKE_HOOK.lock() = Some(hook);
}

fn dispatch_hid_wakeups(ports: Vec<(Arc<IpcPort>, u32, u64)>) {
    let wake_cb = *HID_PORT_WAKE_HOOK.lock();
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
        if let Some(cb) = wake_cb {
            cb(&port);
        }
    }
}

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
                        })
                    }
                    _ => {
                        let mac_key = evdev_to_mac_keycode(code);
                        if let Some((mask, is_toggle)) = modifier_mask_for_evdev(code) {
                            if is_toggle {
                                if value != 0 {
                                    st.modifiers ^= mask;
                                }
                            } else if value != 0 {
                                st.modifiers |= mask;
                            } else {
                                st.modifiers &= !mask;
                            }
                            Some(NxEventRecord {
                                ev_type: NX_FLAGSCHANGED,
                                x: st.cursor_x,
                                y: st.cursor_y,
                                timestamp_ns,
                                flags: st.modifiers,
                                window: 0,
                                data0: 0,
                                data1: mac_key as u64,
                            })
                        } else {
                            Some(NxEventRecord {
                                ev_type: if value != 0 { NX_KEYDOWN } else { NX_KEYUP },
                                x: st.cursor_x,
                                y: st.cursor_y,
                                timestamp_ns,
                                flags: st.modifiers | mac_keycode_extra_flags(mac_key),
                                window: 0,
                                data0: u64::from(value == 2) << 16,
                                data1: mac_key as u64,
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
                        })
                    }
                    _ => None,
                },
                EV_SYN | _ => None,
            };

            if let Some(rec) = maybe_rec {
                st.push_nx_event(rec);
                st.notify_snapshot()
            } else {
                Vec::new()
            }
        };

        dispatch_hid_wakeups(ports_to_notify);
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

/// Connect type `1` (`kIOHIDServerConnectType`) & `3` (`kIOHIDEventSystemConnectType`):
/// `IOHIDUserClient` mapping `EvGlobals` (`kIOHIDGlobalMemory = 0`) and implementing selectors `0..=8`.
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
                        st.push_nx_raw_slot(slot);
                        ports_to_wake = st.notify_snapshot();
                    } else {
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
                        }
                    } else {
                        return Err(KernReturn::IoBadArgument);
                    };
                        st.push_nx_event(rec);
                        ports_to_wake = st.notify_snapshot();
                    }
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

/// Connect type `0` (`kIOHIDParamConnectType`): `IOHIDParamUserClient` for HID parameter read/write.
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

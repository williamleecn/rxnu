//! macOS 15.2 `IOHIDSystem`, `EvGlobals` shared event ring, Linux evdev -> `NXEvent` translation,
//! `IOHIDUserClient`, and `IOHIDParamUserClient`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{
    CountSpec, IoRegistry, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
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

static HID_USER_METHODS: [MethodSpec; 4] = [
    hid_method(K_IOHID_UC_CREATE_SHMEM),
    hid_method(K_IOHID_UC_SET_CURSOR_BOUNDS),
    hid_method(K_IOHID_UC_GET_EVENT_STATUS),
    hid_method(K_IOHID_UC_POP_EVENT),
];

static HID_PARAM_METHODS: [MethodSpec; 2] = [
    hid_method(K_IOHID_PARAM_GET),
    hid_method(K_IOHID_PARAM_SET),
];

/// Decoded 48-byte `NXEQElement` ring entry stored inside `EvGlobals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NxEventRecord {
    pub ev_type: u32,
    pub x: i32,
    pub y: i32,
    pub timestamp_ns: u64,
    pub flags: u32,
    pub window: u32,
    pub data0: u64,
    pub data1: u64,
}

impl NxEventRecord {
    pub fn encode(&self) -> [u8; NX_EQ_ELEMENT_SIZE] {
        let mut out = [0u8; NX_EQ_ELEMENT_SIZE];
        out[NX_EQ_OFF_TYPE..NX_EQ_OFF_TYPE + 4].copy_from_slice(&self.ev_type.to_le_bytes());
        out[NX_EQ_OFF_X..NX_EQ_OFF_X + 4].copy_from_slice(&self.x.to_le_bytes());
        out[NX_EQ_OFF_Y..NX_EQ_OFF_Y + 4].copy_from_slice(&self.y.to_le_bytes());
        out[NX_EQ_OFF_TIMESTAMP_NS..NX_EQ_OFF_TIMESTAMP_NS + 8]
            .copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[NX_EQ_OFF_FLAGS..NX_EQ_OFF_FLAGS + 4].copy_from_slice(&self.flags.to_le_bytes());
        out[NX_EQ_OFF_WINDOW..NX_EQ_OFF_WINDOW + 4].copy_from_slice(&self.window.to_le_bytes());
        out[NX_EQ_OFF_DATA0..NX_EQ_OFF_DATA0 + 8].copy_from_slice(&self.data0.to_le_bytes());
        out[NX_EQ_OFF_DATA1..NX_EQ_OFF_DATA1 + 8].copy_from_slice(&self.data1.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < NX_EQ_ELEMENT_SIZE {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
        let i32_at = |o: usize| i32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
        let u64_at = |o: usize| {
            u64::from_le_bytes([
                src[o],
                src[o + 1],
                src[o + 2],
                src[o + 3],
                src[o + 4],
                src[o + 5],
                src[o + 6],
                src[o + 7],
            ])
        };
        Some(Self {
            ev_type: u32_at(NX_EQ_OFF_TYPE),
            x: i32_at(NX_EQ_OFF_X),
            y: i32_at(NX_EQ_OFF_Y),
            timestamp_ns: u64_at(NX_EQ_OFF_TIMESTAMP_NS),
            flags: u32_at(NX_EQ_OFF_FLAGS),
            window: u32_at(NX_EQ_OFF_WINDOW),
            data0: u64_at(NX_EQ_OFF_DATA0),
            data1: u64_at(NX_EQ_OFF_DATA1),
        })
    }
}

/// Translates Linux evdev `KEY_*` scancodes to macOS HIToolbox virtual keycodes (`kVK_*`).
pub const fn evdev_to_mac_keycode(code: u16) -> u16 {
    match code {
        1 => 0x35,   // KEY_ESC -> kVK_Escape
        2 => 0x12,   // KEY_1
        3 => 0x13,   // KEY_2
        4 => 0x14,   // KEY_3
        5 => 0x15,   // KEY_4
        6 => 0x17,   // KEY_5
        7 => 0x16,   // KEY_6
        8 => 0x1A,   // KEY_7
        9 => 0x1C,   // KEY_8
        10 => 0x19,  // KEY_9
        11 => 0x1D,  // KEY_0
        12 => 0x1B,  // KEY_MINUS
        13 => 0x18,  // KEY_EQUAL
        14 => 0x33,  // KEY_BACKSPACE -> kVK_Delete
        15 => 0x30,  // KEY_TAB
        16 => 0x0C,  // KEY_Q
        17 => 0x0D,  // KEY_W
        18 => 0x0E,  // KEY_E
        19 => 0x0F,  // KEY_R
        20 => 0x11,  // KEY_T
        21 => 0x10,  // KEY_Y
        22 => 0x20,  // KEY_U
        23 => 0x22,  // KEY_I
        24 => 0x1F,  // KEY_O
        25 => 0x23,  // KEY_P
        26 => 0x21,  // KEY_LEFTBRACE
        27 => 0x1E,  // KEY_RIGHTBRACE
        28 => 0x24,  // KEY_ENTER -> kVK_Return
        29 => 0x3B,  // KEY_LEFTCTRL -> kVK_Control
        30 => 0x00,  // KEY_A
        31 => 0x01,  // KEY_S
        32 => 0x02,  // KEY_D
        33 => 0x03,  // KEY_F
        34 => 0x05,  // KEY_G
        35 => 0x04,  // KEY_H
        36 => 0x26,  // KEY_J
        37 => 0x28,  // KEY_K
        38 => 0x25,  // KEY_L
        39 => 0x29,  // KEY_SEMICOLON
        40 => 0x27,  // KEY_APOSTROPHE
        41 => 0x32,  // KEY_GRAVE
        42 => 0x38,  // KEY_LEFTSHIFT -> kVK_Shift
        43 => 0x2A,  // KEY_BACKSLASH
        44 => 0x06,  // KEY_Z
        45 => 0x07,  // KEY_X
        46 => 0x08,  // KEY_C
        47 => 0x09,  // KEY_V
        48 => 0x0B,  // KEY_B
        49 => 0x2D,  // KEY_N
        50 => 0x2E,  // KEY_M
        51 => 0x2B,  // KEY_COMMA
        52 => 0x2F,  // KEY_DOT
        53 => 0x2C,  // KEY_SLASH
        54 => 0x3C,  // KEY_RIGHTSHIFT -> kVK_RightShift
        56 => 0x3A,  // KEY_LEFTALT -> kVK_Option
        57 => 0x31,  // KEY_SPACE
        58 => 0x39,  // KEY_CAPSLOCK -> kVK_CapsLock
        59 => 0x7A,  // KEY_F1
        60 => 0x78,  // KEY_F2
        61 => 0x63,  // KEY_F3
        62 => 0x76,  // KEY_F4
        63 => 0x60,  // KEY_F5
        64 => 0x61,  // KEY_F6
        65 => 0x62,  // KEY_F7
        66 => 0x64,  // KEY_F8
        67 => 0x65,  // KEY_F9
        68 => 0x6D,  // KEY_F10
        87 => 0x67,  // KEY_F11
        88 => 0x6F,  // KEY_F12
        97 => 0x3E,  // KEY_RIGHTCTRL -> kVK_RightControl
        100 => 0x3D, // KEY_RIGHTALT -> kVK_RightOption
        102 => 0x73, // KEY_HOME
        103 => 0x7E, // KEY_UP -> kVK_UpArrow
        104 => 0x74, // KEY_PAGEUP
        105 => 0x7B, // KEY_LEFT -> kVK_LeftArrow
        106 => 0x7C, // KEY_RIGHT -> kVK_RightArrow
        107 => 0x77, // KEY_END
        108 => 0x7D, // KEY_DOWN -> kVK_DownArrow
        109 => 0x79, // KEY_PAGEDOWN
        111 => 0x75, // KEY_DELETE -> kVK_ForwardDelete
        125 => 0x37, // KEY_LEFTMETA -> kVK_Command
        126 => 0x36, // KEY_RIGHTMETA -> kVK_RightCommand
        _ => 0xFF,
    }
}

struct HidNotifyEntry {
    client_id: u64,
    notify_type: u32,
    port: Arc<IpcPort>,
    refcon: u64,
}

struct HidState {
    ev_globals: SharedPageBuffer,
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
        params.insert("HIDMouseAcceleration".to_string(), OsValue::u32(0x0001_0000));

        let mut st = Self {
            ev_globals,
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
            .write_u32(EV_GLOBALS_OFF_STRUCT_SIZE, EV_GLOBALS_TOTAL_BYTES as u32);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_RING_CAPACITY, EV_GLOBALS_RING_CAPACITY as u32);
        st.ev_globals
            .write_u32(EV_GLOBALS_OFF_RING_OFFSET, EV_GLOBALS_HEADER_SIZE as u32);
        st.sync_header();
        st
    }

    fn sync_header(&mut self) {
        self.ev_globals
            .write_u32(EV_GLOBALS_OFF_EVENT_HEAD, self.head);
        self.ev_globals
            .write_u32(EV_GLOBALS_OFF_EVENT_TAIL, self.tail);
        self.ev_globals
            .write_u32(EV_GLOBALS_OFF_EVENT_FLAGS, self.modifiers);
        self.ev_globals
            .write_u32(EV_GLOBALS_OFF_BUTTONS, self.buttons);
        self.ev_globals
            .write_i32(EV_GLOBALS_OFF_CURSOR_X, self.cursor_x);
        self.ev_globals
            .write_i32(EV_GLOBALS_OFF_CURSOR_Y, self.cursor_y);
        self.ev_globals
            .write_i16(EV_GLOBALS_OFF_BOUNDS_MINX, self.bounds.minx);
        self.ev_globals
            .write_i16(EV_GLOBALS_OFF_BOUNDS_MAXX, self.bounds.maxx);
        self.ev_globals
            .write_i16(EV_GLOBALS_OFF_BOUNDS_MINY, self.bounds.miny);
        self.ev_globals
            .write_i16(EV_GLOBALS_OFF_BOUNDS_MAXY, self.bounds.maxy);
        self.ev_globals
            .write_u64(EV_GLOBALS_OFF_TOTAL_ENQUEUED, self.total_enqueued);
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

    fn push_nx_event(&mut self, rec: NxEventRecord) {
        let idx = (self.tail as usize) % EV_GLOBALS_RING_CAPACITY;
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        self.ev_globals.write_bytes(off, &rec.encode());
        self.tail = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        if self.tail == self.head {
            self.head = ((self.head as usize + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        }
        self.total_enqueued = self.total_enqueued.saturating_add(1);
        self.sync_header();
    }

    fn pop_nx_event(&mut self) -> Option<NxEventRecord> {
        if self.head == self.tail {
            return None;
        }
        let idx = (self.head as usize) % EV_GLOBALS_RING_CAPACITY;
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        let rec = NxEventRecord::decode(self.ev_globals.read_slice(off, NX_EQ_ELEMENT_SIZE)?)?;
        self.head = ((idx + 1) % EV_GLOBALS_RING_CAPACITY) as u32;
        self.sync_header();
        Some(rec)
    }

    fn modifier_mask_for_evdev(code: u16) -> Option<(u32, bool)> {
        match code {
            42 | 54 => Some((NX_SHIFTMASK, false)),
            29 | 97 => Some((NX_CONTROLMASK, false)),
            56 | 100 => Some((NX_ALTERNATEMASK, false)),
            125 | 126 => Some((NX_COMMANDMASK, false)),
            58 => Some((NX_ALPHASHIFTMASK, true)),
            _ => None,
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
        self.core.state.lock().ev_globals.as_bytes().to_vec()
    }

    pub fn read_ring_event(&self, index: usize) -> Option<NxEventRecord> {
        if index >= EV_GLOBALS_RING_CAPACITY {
            return None;
        }
        let st = self.core.state.lock();
        let off = EV_GLOBALS_HEADER_SIZE + index * NX_EQ_ELEMENT_SIZE;
        NxEventRecord::decode(st.ev_globals.read_slice(off, NX_EQ_ELEMENT_SIZE)?)
    }

    pub fn pop_event(&self) -> Option<NxEventRecord> {
        self.core.state.lock().pop_nx_event()
    }

    pub fn event_counts(&self) -> (u32, u32, u64) {
        let st = self.core.state.lock();
        (st.head, st.tail, st.total_enqueued)
    }

    /// Translates a Linux evdev input tuple into a macOS `NXEvent` in `EvGlobals` and wakes all
    /// registered `IOHIDUserClient` Mach notification ports.
    pub fn post_evdev_event(&self, ev_type: u16, code: u16, value: i32, timestamp_ns: u64) {
        let ports_to_notify: Vec<(Arc<IpcPort>, u32, u64)> = {
            let mut st = self.core.state.lock();
            let maybe_rec = match ev_type {
                EV_KEY => match code {
                    BTN_LEFT => {
                        if value != 0 {
                            st.buttons |= 1;
                        } else {
                            st.buttons &= !1;
                        }
                        Some(NxEventRecord {
                            ev_type: if value != 0 {
                                NX_LMOUSEDOWN
                            } else {
                                NX_LMOUSEUP
                            },
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: 0,
                            data1: st.buttons as u64,
                        })
                    }
                    BTN_RIGHT => {
                        if value != 0 {
                            st.buttons |= 2;
                        } else {
                            st.buttons &= !2;
                        }
                        Some(NxEventRecord {
                            ev_type: if value != 0 {
                                NX_RMOUSEDOWN
                            } else {
                                NX_RMOUSEUP
                            },
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: 1,
                            data1: st.buttons as u64,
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
                        if let Some((mask, is_toggle)) = HidState::modifier_mask_for_evdev(code) {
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
                                data0: mac_key as u64,
                                data1: st.modifiers as u64,
                            })
                        } else {
                            Some(NxEventRecord {
                                ev_type: if value != 0 { NX_KEYDOWN } else { NX_KEYUP },
                                x: st.cursor_x,
                                y: st.cursor_y,
                                timestamp_ns,
                                flags: st.modifiers,
                                window: 0,
                                data0: mac_key as u64,
                                data1: u64::from(value == 2),
                            })
                        }
                    }
                },
                EV_REL => match code {
                    REL_X => {
                        st.cursor_x = st.cursor_x.saturating_add(value);
                        st.clamp_cursor();
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: (value as i64) as u64,
                            data1: 0,
                        })
                    }
                    REL_Y => {
                        st.cursor_y = st.cursor_y.saturating_add(value);
                        st.clamp_cursor();
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: 0,
                            data1: (value as i64) as u64,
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
                        let span = ((st.bounds.maxx as i64) - (st.bounds.minx as i64)).max(1);
                        let scaled =
                            ((value.clamp(0, st.abs_max_x) as i64) * span) / (st.abs_max_x as i64);
                        st.cursor_x = (st.bounds.minx as i32).saturating_add(scaled as i32);
                        st.clamp_cursor();
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: st.cursor_x as u64,
                            data1: st.cursor_y as u64,
                        })
                    }
                    ABS_Y => {
                        let span = ((st.bounds.maxy as i64) - (st.bounds.miny as i64)).max(1);
                        let scaled =
                            ((value.clamp(0, st.abs_max_y) as i64) * span) / (st.abs_max_y as i64);
                        st.cursor_y = (st.bounds.miny as i32).saturating_add(scaled as i32);
                        st.clamp_cursor();
                        Some(NxEventRecord {
                            ev_type: st.move_event_type(),
                            x: st.cursor_x,
                            y: st.cursor_y,
                            timestamp_ns,
                            flags: st.modifiers,
                            window: 0,
                            data0: st.cursor_x as u64,
                            data1: st.cursor_y as u64,
                        })
                    }
                    _ => None,
                },
                EV_SYN | _ => None,
            };

            if let Some(rec) = maybe_rec {
                st.push_nx_event(rec);
                st.notify_ports
                    .iter()
                    .map(|e| (Arc::clone(&e.port), e.notify_type, e.refcon))
                    .collect()
            } else {
                Vec::new()
            }
        };

        for (port, _ntype, refcon) in ports_to_notify {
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
            "HIDEventQueueCapacity",
            OsValue::u32(EV_GLOBALS_RING_CAPACITY as u32),
        );
        out.insert(
            "HIDParameters",
            OsValue::Dict(st.params.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
        );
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
            K_IOHID_USER_CONNECT_TYPE => Ok(Arc::new(IoHidUserClient {
                core: Arc::clone(&self.core),
                client_id: self.core.next_client_id.fetch_add(1, Ordering::Relaxed),
            })),
            K_IOHID_PARAM_CONNECT_TYPE => Ok(Arc::new(IoHidParamUserClient {
                core: Arc::clone(&self.core),
            })),
            _ => Err(KernReturn::IoBadArgument),
        }
    }
}

/// Connect type `0`: `IOHIDUserClient` mapping `EvGlobals` and receiving event wakeups.
pub struct IoHidUserClient {
    core: Arc<HidCore>,
    client_id: u64,
}

impl UserClient for IoHidUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOHIDUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &HID_USER_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let mut st = self.core.state.lock();
        match selector {
            K_IOHID_UC_CREATE_SHMEM => {
                args.scalars_out.push(st.ev_globals.len() as u64);
                args.scalars_out.push(EV_GLOBALS_RING_CAPACITY as u64);
                args.scalars_out.push(EV_GLOBALS_HEADER_SIZE as u64);
                Ok(())
            }
            K_IOHID_UC_SET_CURSOR_BOUNDS => {
                let bounds = if args.struct_in.len() >= IO_GBOUNDS_SIZE {
                    IoGBounds::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?
                } else if args.scalars_in.len() >= 4 {
                    IoGBounds {
                        minx: args.scalars_in[0] as i16,
                        maxx: args.scalars_in[1] as i16,
                        miny: args.scalars_in[2] as i16,
                        maxy: args.scalars_in[3] as i16,
                    }
                } else {
                    return Err(KernReturn::IoBadArgument);
                };
                st.bounds = bounds;
                st.clamp_cursor();
                st.sync_header();
                Ok(())
            }
            K_IOHID_UC_GET_EVENT_STATUS => {
                args.scalars_out.push(st.head as u64);
                args.scalars_out.push(st.tail as u64);
                args.scalars_out.push(st.modifiers as u64);
                args.scalars_out.push(st.buttons as u64);
                args.scalars_out.push(st.cursor_x as u32 as u64);
                args.scalars_out.push(st.cursor_y as u32 as u64);
                args.scalars_out.push(st.total_enqueued);
                Ok(())
            }
            K_IOHID_UC_POP_EVENT => {
                if let Some(rec) = st.pop_nx_event() {
                    args.scalars_out.push(1);
                    args.struct_out.extend_from_slice(&rec.encode());
                } else {
                    args.scalars_out.push(0);
                }
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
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

    fn client_close(&self) {
        self.core
            .state
            .lock()
            .notify_ports
            .retain(|e| e.client_id != self.client_id);
    }
}

/// Connect type `1`: `IOHIDParamUserClient` for HID parameter read/write.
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

/// Publishes the singleton `IOHIDSystem` node under the `IoRegistry` root.
pub fn publish_hid_system(registry: &Arc<IoRegistry>) -> (Arc<IoHidSystemService>, Arc<RegistryEntry>) {
    let svc = IoHidSystemService::new();
    let entry = registry.root().publish_named_child(
        "IOHIDSystem",
        "com.apple.iokit.IOHIDSystem",
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    svc.bind_entry(&entry);
    (svc, entry)
}

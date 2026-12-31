#![forbid(unsafe_code)]

//! macOS 15.2 `NXEQElement` (`NxEventRecord`) wire codec, Linux evdev -> HIToolbox
//! `kVK_*` virtual keycode table, L/R device modifier tracker, and US ANSI translator.

#[path = "hid_keymap_p63.rs"]
mod hid_keymap_p63;
pub use self::hid_keymap_p63::*;

use crate::consts::*;

/// Decoded 96-byte `NXEQElement` ring entry stored inside `EvGlobals`.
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
    pub keyboard_type: u32,
    pub uni_char_count: u16,
    pub uni_chars: [u16; NX_EQ_MAX_UNI_CHARS],
    pub scroll_point_delta1: i32,
    pub scroll_point_delta2: i32,
}

impl NxEventRecord {
    pub fn write_to_slot(&self, out: &mut [u8; NX_EQ_ELEMENT_SIZE]) {
        out[NX_EQ_OFF_TYPE..NX_EQ_OFF_TYPE + 4].copy_from_slice(&self.ev_type.to_le_bytes());
        out[NX_EQ_OFF_X..NX_EQ_OFF_X + 4].copy_from_slice(&self.x.to_le_bytes());
        out[NX_EQ_OFF_Y..NX_EQ_OFF_Y + 4].copy_from_slice(&self.y.to_le_bytes());
        out[NX_EQ_OFF_TIMESTAMP_NS..NX_EQ_OFF_TIMESTAMP_NS + 8]
            .copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[NX_EQ_OFF_FLAGS..NX_EQ_OFF_FLAGS + 4].copy_from_slice(&self.flags.to_le_bytes());
        out[NX_EQ_OFF_WINDOW..NX_EQ_OFF_WINDOW + 4].copy_from_slice(&self.window.to_le_bytes());
        out[NX_EQ_OFF_DATA0..NX_EQ_OFF_DATA0 + 8].copy_from_slice(&self.data0.to_le_bytes());
        out[NX_EQ_OFF_DATA1..NX_EQ_OFF_DATA1 + 8].copy_from_slice(&self.data1.to_le_bytes());

        if matches!(self.ev_type, NX_KEYDOWN | NX_KEYUP | NX_FLAGSCHANGED) {
            let cnt = if self.uni_char_count != 0 {
                self.uni_char_count.min(NX_EQ_MAX_UNI_CHARS as u16)
            } else {
                let raw_cnt = (self.data0 & 0xFFFF) as u16;
                if (raw_cnt as usize) <= NX_EQ_MAX_UNI_CHARS {
                    raw_cnt
                } else {
                    0
                }
            };
            out[NX_EQ_OFF_DATA0..NX_EQ_OFF_DATA0 + 2].copy_from_slice(&cnt.to_le_bytes());
            out[NX_EQ_OFF_KEYBOARD_TYPE..NX_EQ_OFF_KEYBOARD_TYPE + 4]
                .copy_from_slice(&self.keyboard_type.to_le_bytes());
            for (i, &uch) in self.uni_chars.iter().enumerate() {
                let off = NX_EQ_OFF_UNI_CHAR + i * 2;
                out[off..off + 2].copy_from_slice(&uch.to_le_bytes());
            }
        } else if self.ev_type == NX_SCROLLWHEEL {
            out[NX_EQ_OFF_SCROLL_POINT_DELTA1..NX_EQ_OFF_SCROLL_POINT_DELTA1 + 4]
                .copy_from_slice(&self.scroll_point_delta1.to_le_bytes());
            out[NX_EQ_OFF_SCROLL_POINT_DELTA2..NX_EQ_OFF_SCROLL_POINT_DELTA2 + 4]
                .copy_from_slice(&self.scroll_point_delta2.to_le_bytes());
        }
    }

    pub fn encode(&self) -> [u8; NX_EQ_ELEMENT_SIZE] {
        let mut out = [0u8; NX_EQ_ELEMENT_SIZE];
        self.write_to_slot(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() < NX_EQ_ELEMENT_SIZE {
            return None;
        }
        let u16_at = |o: usize| u16::from_le_bytes([src[o], src[o + 1]]);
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
        let ev_type = u32_at(NX_EQ_OFF_TYPE);
        let (keyboard_type, uni_char_count, uni_chars) =
            if matches!(ev_type, NX_KEYDOWN | NX_KEYUP | NX_FLAGSCHANGED) {
                let mut u = [0u16; NX_EQ_MAX_UNI_CHARS];
                for (i, slot) in u.iter_mut().enumerate() {
                    *slot = u16_at(NX_EQ_OFF_UNI_CHAR + i * 2);
                }
                (
                    u32_at(NX_EQ_OFF_KEYBOARD_TYPE),
                    u16_at(NX_EQ_OFF_DATA0),
                    u,
                )
            } else {
                (0, 0, [0u16; NX_EQ_MAX_UNI_CHARS])
            };
        let (scroll_point_delta1, scroll_point_delta2) = if ev_type == NX_SCROLLWHEEL {
            (
                i32_at(NX_EQ_OFF_SCROLL_POINT_DELTA1),
                i32_at(NX_EQ_OFF_SCROLL_POINT_DELTA2),
            )
        } else {
            (0, 0)
        };
        Some(Self {
            ev_type,
            x: i32_at(NX_EQ_OFF_X),
            y: i32_at(NX_EQ_OFF_Y),
            timestamp_ns: u64_at(NX_EQ_OFF_TIMESTAMP_NS),
            flags: u32_at(NX_EQ_OFF_FLAGS),
            window: u32_at(NX_EQ_OFF_WINDOW),
            data0: u64_at(NX_EQ_OFF_DATA0),
            data1: u64_at(NX_EQ_OFF_DATA1),
            keyboard_type,
            uni_char_count,
            uni_chars,
            scroll_point_delta1,
            scroll_point_delta2,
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
        96 => 0x4C,  // KEY_KPENTER -> kVK_ANSI_KeypadEnter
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

/// Decodes macOS 15.2 `IOKit.framework` `_IOHIDPostEvent` 72-byte (`0x48`) `IOHIDSystemPostEventData`
/// into a 96-byte `NXEQElement` ring slot, enforcing `uniCharCount <= 8` on keyboard/modifier events
/// so `SkyLight` V3 `SLSEventRecord` serialization never dereferences a null `0xe0` appendix.
pub fn build_iohid_post_event_slot(
    src: &[u8],
    cur_x: i32,
    cur_y: i32,
    cur_flags: u32,
    timestamp_ns: u64,
) -> Option<([u8; NX_EQ_ELEMENT_SIZE], i32, i32, bool)> {
    if src.len() != IOHID_POST_EVENT_DATA_SIZE {
        return None;
    }
    let u32_at = |o: usize| u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
    let i32_at = |o: usize| i32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]]);
    let i16_at = |o: usize| i16::from_le_bytes([src[o], src[o + 1]]);

    let ev_type = u32_at(4);
    let loc_x = i16_at(8) as i32;
    let loc_y = i16_at(10) as i32;
    let options = u32_at(60);
    let set_cursor = (options & K_IOHID_SET_CURSOR_POSITION) != 0;
    let (eff_x, eff_y) = if set_cursor || loc_x != 0 || loc_y != 0 {
        (loc_x, loc_y)
    } else {
        (cur_x, cur_y)
    };
    let raw_flags = u32_at(64);
    let eff_flags = if (options & K_IOHID_SET_GLOBAL_EVENT_FLAGS) != 0 || raw_flags != 0 {
        raw_flags
    } else {
        cur_flags
    };
    let ext_pid = i32_at(68);

    let mut out = [0u8; NX_EQ_ELEMENT_SIZE];
    out[NX_EQ_OFF_TYPE..NX_EQ_OFF_TYPE + 4].copy_from_slice(&ev_type.to_le_bytes());
    out[NX_EQ_OFF_X..NX_EQ_OFF_X + 4].copy_from_slice(&eff_x.to_le_bytes());
    out[NX_EQ_OFF_Y..NX_EQ_OFF_Y + 4].copy_from_slice(&eff_y.to_le_bytes());
    out[NX_EQ_OFF_TIMESTAMP_NS..NX_EQ_OFF_TIMESTAMP_NS + 8]
        .copy_from_slice(&timestamp_ns.to_le_bytes());
    out[NX_EQ_OFF_FLAGS..NX_EQ_OFF_FLAGS + 4].copy_from_slice(&eff_flags.to_le_bytes());
    out[NX_EQ_OFF_EXT_PID..NX_EQ_OFF_EXT_PID + 4].copy_from_slice(&ext_pid.to_le_bytes());
    out[NX_EQ_OFF_DATA0..NX_EQ_OFF_DATA0 + 48].copy_from_slice(&src[12..60]);
    if matches!(ev_type, NX_KEYDOWN | NX_KEYUP | NX_FLAGSCHANGED) {
        let uni_cnt = u16::from_le_bytes([out[NX_EQ_OFF_DATA0], out[NX_EQ_OFF_DATA0 + 1]]);
        if (uni_cnt as usize) > NX_EQ_MAX_UNI_CHARS {
            out[NX_EQ_OFF_DATA0] = 0;
            out[NX_EQ_OFF_DATA0 + 1] = 0;
        }
    }
    Some((out, eff_x, eff_y, set_cursor))
}

/// Extracts persistent sticky modifier flags from a 72-byte `_IOHIDPostEvent` payload when
/// `K_IOHID_SET_GLOBAL_EVENT_FLAGS` (`options & 2`) is set.
pub fn iohid_post_event_global_flags(src: &[u8]) -> Option<u32> {
    if src.len() != IOHID_POST_EVENT_DATA_SIZE {
        return None;
    }
    let options = u32::from_le_bytes([src[60], src[61], src[62], src[63]]);
    if (options & K_IOHID_SET_GLOBAL_EVENT_FLAGS) == 0 {
        return None;
    }
    let raw_flags = u32::from_le_bytes([src[64], src[65], src[66], src[67]]);
    Some(raw_flags & !NX_NONCOALSESCEDMASK)
}

/// Returns extra `IOLLEvent.h` non-sticky key event flags (`NX_SECONDARYFNMASK`, `NX_NUMERICPADMASK`)
/// required by `SkyLight` (`sHIDContinuation`) and AppKit for function, navigation, keypad, and arrow keys.
pub const fn mac_keycode_extra_flags(mac_key: u16) -> u32 {
    match mac_key {
        0x7B..=0x7E => NX_NUMERICPADMASK | NX_SECONDARYFNMASK,
        0x4C => NX_NUMERICPADMASK,
        0x60..=0x65 | 0x67 | 0x6D | 0x6F | 0x73..=0x7A => NX_SECONDARYFNMASK,
        _ => 0,
    }
}

/// Encodes `NXEventData.scrollWheel` (`IOLLEvent.h`) without sign-extending negative deltas into
/// `deltaAxis2`/`deltaAxis3`/`reserved1` (which would falsely flip `isContinuous`/`precise=True`
/// and inject bogus horizontal scroll on downward wheel ticks!):
/// - `data0`: `deltaAxis1(i16)` in bits `0..16`, `deltaAxis2(i16)` in bits `16..32`, `deltaAxis3=0`, `reserved1=0`
/// - `data1`: `fixedDeltaAxis1(i32, 16.16)` in bits `0..32`, `fixedDeltaAxis2(i32, 16.16)` in bits `32..64`
pub const fn encode_nx_scroll_wheel_data(
    delta_axis1: i16,
    delta_axis2: i16,
    fixed_delta_axis1: i32,
    fixed_delta_axis2: i32,
) -> (u64, u64) {
    let d0 = ((delta_axis1 as u16) as u64) | (((delta_axis2 as u16) as u64) << 16);
    let d1 = ((fixed_delta_axis1 as u32) as u64) | (((fixed_delta_axis2 as u32) as u64) << 32);
    (d0, d1)
}

/// Encodes `NXEventData.mouse` (`data0`, `data1`) for `NX_LMOUSEDOWN`/`UP` and `NX_RMOUSEDOWN`/`UP`:
/// - `data0`: `subx(u8) | suby(u8)<<8 | eventNum(u16)<<16 | click(u32)<<32`
/// - `data1`: `pressure(u8) | buttonNumber(u8)<<8 | subType(u8=0)<<16`
pub const fn encode_nx_mouse_button_data(
    event_num: u16,
    click_count: u32,
    down: bool,
    button_num: u8,
) -> (u64, u64) {
    let d0 = ((event_num as u64) << 16) | ((click_count as u64) << 32);
    let pressure = if down { 0xFFu64 } else { 0u64 };
    let d1 = pressure | ((button_num as u64) << 8);
    (d0, d1)
}

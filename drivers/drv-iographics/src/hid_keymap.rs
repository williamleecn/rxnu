//! macOS 15.2 `NXEQElement` (`NxEventRecord`) wire codec and Linux evdev -> HIToolbox
//! `kVK_*` virtual keycode translation table.

use crate::consts::*;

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

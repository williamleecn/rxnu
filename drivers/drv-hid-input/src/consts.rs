#![forbid(unsafe_code)]
//! VirtIO-Input (`VirtIO 1.2 §5.8`, PCIe `1af4:1052`), Intel VT-d DMA `eventq`,
//! and Darwin `IOHIDSystem` Event Ring Constants (`Stage M10..M49` — `v8.4.0`).

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_KEYBOARD_MODERN_DEV_ID: u16 = 0x1052;
pub const VIRTIO_INPUT_MODERN_DEV_ID: u16 = 0x1052;

// Intel VT-d IOMMU Domain & IOVA Layout (`dev_idx == 0` uses DID=2 @ 0xD010_0000; `dev_idx >= 1` uses DID=8+ @ +64KiB)
pub const VIRTIO_HID_VTD_DOMAIN_ID: u16 = 2;
pub const VIRTIO_HID_EXTRA_VTD_DOMAIN_BASE: u16 = 8;
pub const VIRTIO_HID_IOVA_BASE: u64 = 0x0000_0000_D010_0000;
pub const VIRTIO_HID_IOVA_STRIDE: u64 = 0x0001_0000;

pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

// `virtio_input_config_select` (`VirtIO 1.2 §5.8.4`)
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

// Linux/VirtIO Evdev Event Types
pub const HID_EV_SYN: u16 = 0x00;
pub const HID_EV_KEY: u16 = 0x01;
pub const HID_EV_REL: u16 = 0x02;
pub const HID_EV_ABS: u16 = 0x03;

// Key, Button, Relative, and Absolute Axis Codes
pub const KEY_R: u16 = 19;
pub const KEY_X: u16 = 45;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_TOUCH: u16 = 0x14A;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const VIRTIO_TABLET_DEFAULT_ABS_MAX: i32 = 32767;
pub const HID_DEFAULT_SCREEN_WIDTH: u32 = 1280;
pub const HID_DEFAULT_SCREEN_HEIGHT: u32 = 800;
// ============================================================================
// Phase 150 (Wave 25 Track 4): Apple IOHIDUsageTables.h & Evdev Parity
// ============================================================================

/// USB / Apple `kHIDPage_*` Usage Pages (`IOHIDUsageTables.h`).
pub const HID_PAGE_UNDEFINED: u16 = 0x00;
pub const HID_PAGE_GENERIC_DESKTOP: u16 = 0x01;
pub const HID_PAGE_SIMULATION: u16 = 0x02;
pub const HID_PAGE_VR: u16 = 0x03;
pub const HID_PAGE_SPORT: u16 = 0x04;
pub const HID_PAGE_GAME: u16 = 0x05;
pub const HID_PAGE_GENERIC_DEVICE_CONTROLS: u16 = 0x06;
pub const HID_PAGE_KEYBOARD_OR_KEYPAD: u16 = 0x07;
pub const HID_PAGE_LEDS: u16 = 0x08;
pub const HID_PAGE_BUTTON: u16 = 0x09;
pub const HID_PAGE_ORDINAL: u16 = 0x0A;
pub const HID_PAGE_TELEPHONY: u16 = 0x0B;
pub const HID_PAGE_CONSUMER: u16 = 0x0C;
pub const HID_PAGE_DIGITIZER: u16 = 0x0D;
pub const HID_PAGE_PID: u16 = 0x0F;
pub const HID_PAGE_UNICODE: u16 = 0x10;
pub const HID_PAGE_ALPHANUMERIC_DISPLAY: u16 = 0x14;
pub const HID_PAGE_SENSOR: u16 = 0x20;
pub const HID_PAGE_POWER_DEVICE: u16 = 0x84;
pub const HID_PAGE_BATTERY_SYSTEM: u16 = 0x85;
pub const HID_PAGE_FIDO_ALLIANCE: u16 = 0xF1D0;
pub const HID_PAGE_APPLE_VENDOR: u16 = 0xFF00;
pub const HID_PAGE_APPLE_VENDOR_KEYBOARD: u16 = 0xFF01;
pub const HID_PAGE_APPLE_VENDOR_TOP_CASE: u16 = 0xFF0F;

/// Core Generic Desktop Usages (`kHIDUsage_GD_*`).
pub const HID_GD_POINTER: u16 = 0x01;
pub const HID_GD_MOUSE: u16 = 0x02;
pub const HID_GD_JOYSTICK: u16 = 0x04;
pub const HID_GD_GAMEPAD: u16 = 0x05;
pub const HID_GD_KEYBOARD: u16 = 0x06;
pub const HID_GD_KEYPAD: u16 = 0x07;
pub const HID_GD_MULTI_AXIS_CONTROLLER: u16 = 0x08;
pub const HID_GD_X: u16 = 0x30;
pub const HID_GD_Y: u16 = 0x31;
pub const HID_GD_Z: u16 = 0x32;
pub const HID_GD_WHEEL: u16 = 0x38;
pub const HID_GD_SYSTEM_CONTROL: u16 = 0x80;

/// Keyboard/Keypad Usages (`kHIDUsage_Keyboard*`).
pub const HID_KEY_A: u16 = 0x04;
pub const HID_KEY_B: u16 = 0x05;
pub const HID_KEY_C: u16 = 0x06;
pub const HID_KEY_D: u16 = 0x07;
pub const HID_KEY_E: u16 = 0x08;
pub const HID_KEY_F: u16 = 0x09;
pub const HID_KEY_G: u16 = 0x0A;
pub const HID_KEY_H: u16 = 0x0B;
pub const HID_KEY_I: u16 = 0x0C;
pub const HID_KEY_J: u16 = 0x0D;
pub const HID_KEY_K: u16 = 0x0E;
pub const HID_KEY_L: u16 = 0x0F;
pub const HID_KEY_M: u16 = 0x10;
pub const HID_KEY_N: u16 = 0x11;
pub const HID_KEY_O: u16 = 0x12;
pub const HID_KEY_P: u16 = 0x13;
pub const HID_KEY_Q: u16 = 0x14;
pub const HID_KEY_R: u16 = 0x15;
pub const HID_KEY_S: u16 = 0x16;
pub const HID_KEY_T: u16 = 0x17;
pub const HID_KEY_U: u16 = 0x18;
pub const HID_KEY_V: u16 = 0x19;
pub const HID_KEY_W: u16 = 0x1A;
pub const HID_KEY_X: u16 = 0x1B;
pub const HID_KEY_Y: u16 = 0x1C;
pub const HID_KEY_Z: u16 = 0x1D;
pub const HID_KEY_1: u16 = 0x1E;
pub const HID_KEY_2: u16 = 0x1F;
pub const HID_KEY_3: u16 = 0x20;
pub const HID_KEY_4: u16 = 0x21;
pub const HID_KEY_5: u16 = 0x22;
pub const HID_KEY_6: u16 = 0x23;
pub const HID_KEY_7: u16 = 0x24;
pub const HID_KEY_8: u16 = 0x25;
pub const HID_KEY_9: u16 = 0x26;
pub const HID_KEY_0: u16 = 0x27;
pub const HID_KEY_RETURN_OR_ENTER: u16 = 0x28;
pub const HID_KEY_ESCAPE: u16 = 0x29;
pub const HID_KEY_DELETE_OR_BACKSPACE: u16 = 0x2A;
pub const HID_KEY_TAB: u16 = 0x2B;
pub const HID_KEY_SPACEBAR: u16 = 0x2C;
pub const HID_KEY_CAPS_LOCK: u16 = 0x39;
pub const HID_KEY_F1: u16 = 0x3A;
pub const HID_KEY_F2: u16 = 0x3B;
pub const HID_KEY_F3: u16 = 0x3C;
pub const HID_KEY_F4: u16 = 0x3D;
pub const HID_KEY_F5: u16 = 0x3E;
pub const HID_KEY_F6: u16 = 0x3F;
pub const HID_KEY_F7: u16 = 0x40;
pub const HID_KEY_F8: u16 = 0x41;
pub const HID_KEY_F9: u16 = 0x42;
pub const HID_KEY_F10: u16 = 0x43;
pub const HID_KEY_F11: u16 = 0x44;
pub const HID_KEY_F12: u16 = 0x45;
pub const HID_KEY_RIGHT_ARROW: u16 = 0x4F;
pub const HID_KEY_LEFT_ARROW: u16 = 0x50;
pub const HID_KEY_DOWN_ARROW: u16 = 0x51;
pub const HID_KEY_UP_ARROW: u16 = 0x52;
pub const HID_KEY_LEFT_CONTROL: u16 = 0xE0;
pub const HID_KEY_LEFT_SHIFT: u16 = 0xE1;
pub const HID_KEY_LEFT_ALT: u16 = 0xE2;
pub const HID_KEY_LEFT_GUI: u16 = 0xE3;
pub const HID_KEY_RIGHT_CONTROL: u16 = 0xE4;
pub const HID_KEY_RIGHT_SHIFT: u16 = 0xE5;
pub const HID_KEY_RIGHT_ALT: u16 = 0xE6;
pub const HID_KEY_RIGHT_GUI: u16 = 0xE7;

/// Consumer Usages (`kHIDUsage_Csmr_*`).
pub const HID_C_PLAY_OR_PAUSE: u16 = 0x00CD;
pub const HID_C_MUTE: u16 = 0x00E2;
pub const HID_C_VOLUME_INCREMENT: u16 = 0x00E9;
pub const HID_C_VOLUME_DECREMENT: u16 = 0x00EA;
pub const HID_C_AC_PAN: u16 = 0x0238;

/// Linux/VirtIO Evdev Event Types (canonical `EV_*` names).
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_REP: u16 = 0x14;

/// Additional Mouse Button Codes (`BTN_LEFT`/`BTN_RIGHT`/`BTN_TOUCH` defined above).
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_SIDE: u16 = 0x113;
pub const BTN_EXTRA: u16 = 0x114;

/// Translates a Linux/VirtIO evdev key or mouse button code into a USB/Apple `(usage_page, usage_id)` pair.
#[inline]
pub const fn evdev_key_to_hid_usage(evdev_code: u16) -> Option<(u16, u16)> {
    match evdev_code {
        // Mouse buttons -> Button Page (1..=5)
        BTN_LEFT => Some((HID_PAGE_BUTTON, 1)),
        BTN_RIGHT => Some((HID_PAGE_BUTTON, 2)),
        BTN_MIDDLE => Some((HID_PAGE_BUTTON, 3)),
        BTN_SIDE => Some((HID_PAGE_BUTTON, 4)),
        BTN_EXTRA => Some((HID_PAGE_BUTTON, 5)),

        // Navigation, control & function keys
        1 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_ESCAPE)),
        2 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_1)),
        3 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_2)),
        4 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_3)),
        5 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_4)),
        6 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_5)),
        7 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_6)),
        8 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_7)),
        9 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_8)),
        10 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_9)),
        11 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_0)),
        14 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_DELETE_OR_BACKSPACE)),
        15 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_TAB)),
        // QWERTY row
        16 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_Q)),
        17 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_W)),
        18 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_E)),
        19 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_R)),
        20 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_T)),
        21 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_Y)),
        22 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_U)),
        23 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_I)),
        24 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_O)),
        25 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_P)),
        28 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RETURN_OR_ENTER)),
        29 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_LEFT_CONTROL)),
        // ASDF row
        30 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_A)),
        31 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_S)),
        32 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_D)),
        33 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F)),
        34 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_G)),
        35 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_H)),
        36 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_J)),
        37 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_K)),
        38 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_L)),
        42 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_LEFT_SHIFT)),
        // ZXCV row
        44 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_Z)),
        45 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_X)),
        46 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_C)),
        47 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_V)),
        48 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_B)),
        49 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_N)),
        50 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_M)),
        54 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RIGHT_SHIFT)),
        56 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_LEFT_ALT)),
        57 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_SPACEBAR)),
        58 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_CAPS_LOCK)),
        59 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F1)),
        60 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F2)),
        61 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F3)),
        62 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F4)),
        63 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F5)),
        64 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F6)),
        65 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F7)),
        66 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F8)),
        67 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F9)),
        68 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F10)),
        87 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F11)),
        88 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_F12)),
        97 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RIGHT_CONTROL)),
        100 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RIGHT_ALT)),
        103 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_UP_ARROW)),
        105 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_LEFT_ARROW)),
        106 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RIGHT_ARROW)),
        108 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_DOWN_ARROW)),
        125 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_LEFT_GUI)),
        126 => Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_RIGHT_GUI)),
        _ => None,
    }
}

#![forbid(unsafe_code)]

//! Stage M146 (`v28.1.0`, Phase XXX) — Darwin IOKit `IOHIDSystem` / `IOHIDEventSystem`
//! Unified Input Synthesis Bus (`/dev/iohid`), `NXEventData` / `EvGlobals` Bounded Event Ring,
//! Modifier/CapsLock LED State Machine, Clamped 2x Cursor Acceleration, and Fixed-Size
//! Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for the Darwin `IOHIDSystem` / `IOHIDEventSystem` bus (`/dev/iohid`).
pub const DEV_IOHID_PATH: &str = "/dev/iohid";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iohid_event_sys_summary` (`[1, 227]`).
pub const KERN_IOHID_EVENT_SYS_SUMMARY_OID: i32 = 227;

/// Alias for `KERN_IOHID_EVENT_SYS_SUMMARY_OID` (`227`).
pub const CTL_KERN_IOHID_EVENT_SYS_SUMMARY: i32 = KERN_IOHID_EVENT_SYS_SUMMARY_OID;

/// Darwin / NeXTSTEP `IOLLEvent.h` left mouse button down event (`NX_LMOUSEDOWN = 1`).
pub const NX_LMOUSEDOWN: u32 = 1;

/// Darwin / NeXTSTEP `IOLLEvent.h` left mouse button up event (`NX_LMOUSEUP = 2`).
pub const NX_LMOUSEUP: u32 = 2;

/// Darwin / NeXTSTEP `IOLLEvent.h` relative pointer movement event (`NX_MOUSEMOVED = 5`).
pub const NX_MOUSEMOVED: u32 = 5;

/// Darwin / NeXTSTEP `IOLLEvent.h` keyboard key-down event (`NX_KEYDOWN = 10`).
pub const NX_KEYDOWN: u32 = 10;

/// Darwin / NeXTSTEP `IOLLEvent.h` keyboard key-up event (`NX_KEYUP = 11`).
pub const NX_KEYUP: u32 = 11;

/// Darwin / NeXTSTEP `IOLLEvent.h` modifier flags changed event (`NX_FLAGSCHANGED = 12`).
pub const NX_FLAGSCHANGED: u32 = 12;

/// Darwin `NX_ALPHASHIFTMASK` / `kIOHIDKeyboardCapsLock` modifier bit (`1 << 16`).
pub const IOHID_MOD_CAPS_LOCK: u32 = 1 << 16;

/// Darwin `NX_SHIFTMASK` Shift modifier bit (`1 << 17`).
pub const IOHID_MOD_SHIFT: u32 = 1 << 17;

/// Darwin `NX_CONTROLMASK` Control modifier bit (`1 << 18`).
pub const IOHID_MOD_CONTROL: u32 = 1 << 18;

/// Darwin `NX_COMMANDMASK` Command modifier bit (`1 << 20`).
pub const IOHID_MOD_COMMAND: u32 = 1 << 20;

/// Combined bitmask of standard `IOHID_MOD_*` keyboard modifier flags.
pub const IOHID_MOD_KNOWN_MASK: u32 =
    IOHID_MOD_CAPS_LOCK | IOHID_MOD_SHIFT | IOHID_MOD_CONTROL | IOHID_MOD_COMMAND;

/// Hardware keyboard LED bitmask flag for CapsLock indicator (`1 << 0`).
pub const IOHID_LED_CAPS_LOCK: u8 = 1 << 0;

/// Bounded `EvGlobals` kernel FIFO ring capacity (`64` synthesized HID events).
pub const IOHID_RING_CAPACITY: usize = 64;

/// Default `IOHIDSystem` display bounds width in pixels (`1280`).
pub const IOHID_DEFAULT_WIDTH: u32 = 1280;

/// Default `IOHIDSystem` display bounds height in pixels (`800`).
pub const IOHID_DEFAULT_HEIGHT: u32 = 800;

/// Minimum allowed display dimension (`64` pixels) for `set_display_bounds_raw`.
pub const IOHID_MIN_DISPLAY_DIM: u32 = 64;

/// Relative delta threshold (`abs(dx) > 4 || abs(dy) > 4`) triggering 2x pointer acceleration.
pub const IOHID_ACCEL_THRESHOLD: u16 = 4;

/// Fixed wire payload byte lengths for `/dev/iohid` Darwin `ioctl` commands.
pub const IOHID_POST_EVENT_WIRE_LEN: usize = 24;
pub const IOHID_BOUNDS_WIRE_LEN: usize = 8;

/// Darwin `ioctl` `_IOWR('H', 1, IohidPostEventWire)` (`24` bytes): posts and synthesizes an input event.
pub const IOHID_IOC_POST_EVENT: u64 = 0xC018_4801;

/// Darwin `ioctl` `_IOWR('H', 2, IohidPostEventWire)` (`24` bytes): dequeues the oldest queued HID event.
pub const IOHID_IOC_DEQUEUE_EVENT: u64 = 0xC018_4802;

/// Darwin `ioctl` `_IOW('H', 3, IohidBoundsWire)` (`8` bytes): sets root-gated display cursor clamp bounds.
pub const IOHID_IOC_SET_BOUNDS: u64 = 0x8008_4803;

/// Returns `true` if `event_type` is a supported Darwin `NX_*` `IOHIDSystem` event code.
#[inline]
pub const fn is_valid_nx_event_type(event_type: u32) -> bool {
    matches!(
        event_type,
        NX_LMOUSEDOWN | NX_LMOUSEUP | NX_MOUSEMOVED | NX_KEYDOWN | NX_KEYUP | NX_FLAGSCHANGED
    )
}

/// 24-byte wire payload for `IOHID_IOC_POST_EVENT` (`0xC018_4801`) and
/// `IOHID_IOC_DEQUEUE_EVENT` (`0xC018_4802`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IohidPostEventWire {
    pub event_type: u32,
    pub key_or_btn: u16,
    pub dx: i16,
    pub dy: i16,
    pub pad: u16,
    pub modifiers: u32,
    pub out_cursor_x: u32,
    pub out_cursor_y: u32,
}

impl IohidPostEventWire {
    pub const SIZE: usize = IOHID_POST_EVENT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            event_type: 0,
            key_or_btn: 0,
            dx: 0,
            dy: 0,
            pad: 0,
            modifiers: 0,
            out_cursor_x: 0,
            out_cursor_y: 0,
        }
    }

    #[inline]
    pub const fn new(
        event_type: u32,
        key_or_btn: u16,
        dx: i16,
        dy: i16,
        modifiers: u32,
    ) -> Self {
        Self {
            event_type,
            key_or_btn,
            dx,
            dy,
            pad: 0,
            modifiers,
            out_cursor_x: 0,
            out_cursor_y: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOHID_POST_EVENT_WIRE_LEN] {
        let mut out = [0u8; IOHID_POST_EVENT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.event_type.to_le_bytes());
        out[4..6].copy_from_slice(&self.key_or_btn.to_le_bytes());
        out[6..8].copy_from_slice(&self.dx.to_le_bytes());
        out[8..10].copy_from_slice(&self.dy.to_le_bytes());
        out[10..12].copy_from_slice(&self.pad.to_le_bytes());
        out[12..16].copy_from_slice(&self.modifiers.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_cursor_x.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_cursor_y.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOHID_POST_EVENT_WIRE_LEN {
            return None;
        }
        Some(Self {
            event_type: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            key_or_btn: u16::from_le_bytes([raw[4], raw[5]]),
            dx: i16::from_le_bytes([raw[6], raw[7]]),
            dy: i16::from_le_bytes([raw[8], raw[9]]),
            pad: u16::from_le_bytes([raw[10], raw[11]]),
            modifiers: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_cursor_x: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_cursor_y: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 8-byte wire payload for `IOHID_IOC_SET_BOUNDS` (`0x8008_4803`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IohidBoundsWire {
    pub width: u32,
    pub height: u32,
}

impl IohidBoundsWire {
    pub const SIZE: usize = IOHID_BOUNDS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            width: 0,
            height: 0,
        }
    }

    #[inline]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOHID_BOUNDS_WIRE_LEN] {
        let mut out = [0u8; IOHID_BOUNDS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.width.to_le_bytes());
        out[4..8].copy_from_slice(&self.height.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOHID_BOUNDS_WIRE_LEN {
            return None;
        }
        Some(Self {
            width: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            height: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

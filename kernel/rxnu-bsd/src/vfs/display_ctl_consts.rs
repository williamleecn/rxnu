//! `/dev/display0` VESA EDID 1.4 & Dynamic Display Mode Switch Ioctl Constants (`Stage M54` — `v9.4.0`).
//! Isolated per Rule 3 (`*_consts.rs`).

/// `_IOR('D', 1, 32)` — Query 32-byte `DisplayInfoWire` (active/preferred resolution, EDID version, manufacturer, switches).
pub const DISPLAY_IOC_GET_INFO: u64 = 0x4020_4401;
/// `_IOR('D', 2, 64)` — Query up to 8 x `(width: u32, height: u32)` supported display modes (`64` bytes).
pub const DISPLAY_IOC_GET_MODES: u64 = 0x4040_4402;
/// `_IOWR('D', 3, 16)` — Switch display mode (`in: width: u32, height: u32`; `out: switches: u32, flips: u32`).
pub const DISPLAY_IOC_SET_MODE: u64 = 0xC010_4403;

pub const DISPLAY_INFO_WIRE_LEN: usize = 32;
pub const DISPLAY_MODES_WIRE_LEN: usize = 64;
pub const DISPLAY_SET_MODE_WIRE_LEN: usize = 16;

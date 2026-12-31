#![forbid(unsafe_code)]
//! Isolated Darwin 24 ABI constants, selectors, FourCC attributes, struct sizes,
//! shared-memory offsets, and bitflags for `IOGraphicsFamily`, `IOAcceleratorFamily2`,
//! `IOSurfaceRoot`, and `IOHIDSystem`.

// ============================================================================
// IOFramebuffer Connect Types & Memory Types
// ============================================================================

/// Exclusive WindowServer connection (`IOFramebufferUserClient`).
pub const K_IOFB_SERVER_CONNECT_TYPE: u32 = 0;
/// Shared observer connection (`IOFramebufferSharedUserClient`, legacy type `1`).
pub const K_IOFB_SHARED_CONNECT_TYPE: u32 = 1;
/// Diagnostic / parameter connection (`connect_type = 2`).
pub const K_IOFB_DIAGNOSE_CONNECT_TYPE: u32 = 2;
/// Darwin `WindowServer` / `CoreDisplay` shared cursor `StdFBShmem_t` connection (`connect_type = 3`).
pub const K_IOFB_SHARED_CONNECT_TYPE_V3: u32 = 3;

/// System VRAM aperture (`kIOFBSystemAperture`).
pub const K_IOFB_SYSTEM_APERTURE: u32 = 0;
/// Cursor / VBL shared memory (`kIOFBCursorMemory` = `0x64`).
pub const K_IOFB_CURSOR_MEMORY: u32 = 100;
/// Full VRAM mapping (`kIOFBVRAMMemory` = `0x6E`).
pub const K_IOFB_VRAM_MEMORY: u32 = 110;

// ============================================================================
// IOFramebufferUserClient External Method Selectors (0..=25)
// ============================================================================

pub const K_IOFB_EXT_CREATE_SHARED_CURSOR: u32 = 0;
pub const K_IOFB_EXT_GET_PIXEL_INFORMATION: u32 = 1;
pub const K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE: u32 = 2;
pub const K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE: u32 = 3;
pub const K_IOFB_EXT_SET_DISPLAY_MODE: u32 = 4;
pub const K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE: u32 = 5;
pub const K_IOFB_EXT_GET_DISPLAY_MODE_COUNT: u32 = 6;
pub const K_IOFB_EXT_GET_DISPLAY_MODES: u32 = 7;
pub const K_IOFB_EXT_GET_VRAM_MAP_OFFSET: u32 = 8;
pub const K_IOFB_EXT_SET_BOUNDS: u32 = 9;
pub const K_IOFB_EXT_SET_NEW_CURSOR: u32 = 10;
pub const K_IOFB_EXT_SET_GAMMA_TABLE: u32 = 11;
pub const K_IOFB_EXT_SET_CURSOR_VISIBLE: u32 = 12;
pub const K_IOFB_EXT_SET_CURSOR_POSITION: u32 = 13;
pub const K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION: u32 = 14;
pub const K_IOFB_EXT_SET_COLOR_CONVERT_TABLE: u32 = 15;
pub const K_IOFB_EXT_SET_CLUT_WITH_ENTRIES: u32 = 16;
pub const K_IOFB_EXT_VALIDATE_DETAILED_TIMING: u32 = 17;
pub const K_IOFB_EXT_GET_ATTRIBUTE: u32 = 18;
pub const K_IOFB_EXT_SET_ATTRIBUTE: u32 = 19;
/// Apple `IOFramebufferUserClient::sMethods[20]` = `wsStart` (`0` scalars);
/// also accepts `3` scalars (`setHibernateGammaTable`) for legacy RXNU compatibility.
pub const K_IOFB_EXT_WS_START: u32 = 20;
pub const K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE: u32 = 20;
pub const K_IOFB_EXT_END_CONNECTION_CHANGE: u32 = 21;
pub const K_IOFB_EXT_PROCESS_CONNECT_CHANGE: u32 = 22;
pub const K_IOFB_EXT_REQUEST_PROBE: u32 = 23;
pub const K_IOFB_EXT_SET_ATTRIBUTE_FOR_INDEX: u32 = 24;
pub const K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24: u32 = 25;

// ============================================================================
// IOFramebuffer Notifications, OSNotificationHeader64, Cursor & Mode Flags
// ============================================================================

pub const IO_GRAPHICS_TYPES_REV: i32 = 76;
pub const K_IOFB_NS_RENDEZVOUS_U32: u32 = 0x8765_4321;
pub const K_IOFB_NS_RENDEZVOUS: i32 = K_IOFB_NS_RENDEZVOUS_U32 as i32;
pub const K_IOFB_NS_REV_ID: i32 = -IO_GRAPHICS_TYPES_REV;

/// Darwin `kOSNotificationMessageID` (`xnu/iokit/IOKit/OSMessageNotification.h`).
pub const K_OS_NOTIFICATION_MESSAGE_ID: i32 = 53;
/// `sizeof(OSNotificationHeader64)`: `size(4) + type(4) + reference(64)` = `72` bytes.
pub const OS_NOTIFICATION_HEADER64_SIZE: usize = 72;
/// VBL content payload appended after `OSNotificationHeader64`: `vbl_time(8) + vbl_delta(8) + vbl_count(4) + pad(4)` = `24` bytes.
pub const OS_NOTIFICATION_VBL_CONTENT_SIZE: usize = 24;
/// Canonical VBL Mach message ID (`kOSNotificationMessageID = 53`).
pub const K_IOFB_VBL_NOTIFY_ID: i32 = K_OS_NOTIFICATION_MESSAGE_ID;

pub const K_IOFB_DISPLAY_MODE_ALIAS_MASK: u32 = 0x4000_0000;
pub const K_IOFB_CURSOR_VERSION_2: u32 = 2;
pub const K_IOFB_CURSOR_VERSION_3: u32 = 3;
pub const K_IOFB_CURSOR_VERSION_4: u32 = 4;
pub const K_IOFB_DEFAULT_CURSOR_FRAMES: usize = 4;
pub const K_IOFB_MAX_CURSOR_FRAMES: usize = 32;
pub const K_IOFB_MAX_CURSOR_DIM: u32 = 256;
pub const K_IOFB_GAMMA_CHANNELS: u32 = 3;
pub const K_IOFB_MAX_GAMMA_ENTRIES: u32 = 1024;
pub const K_IOFB_MAX_GAMMA_WIDTH: u32 = 16;
pub const K_IOFB_DEFAULT_GAMMA_WIDTH: u32 = 10;
pub const K_IOFB_DEFAULT_GAMMA_COUNT: u32 = 256;
pub const K_IOFB_CLUT_ENTRIES: usize = 256;
pub const K_IOFB_ACK_NOTIFY_MAX_SCALARS: usize = 3;

pub const K_IO_RGB_DIRECT_PIXELS: u32 = 2;
pub const K_IO_DISPLAY_MODE_VALID_FLAG: u32 = 0x0000_0001;
pub const K_IO_DISPLAY_MODE_SAFE_FLAG: u32 = 0x0000_0002;
pub const K_IO_DISPLAY_MODE_DEFAULT_FLAG: u32 = 0x0000_0004;
pub const K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG: u32 = 0x0000_0008;
pub const K_IO_DISPLAY_MODE_VALID_FOR_MIRRORING_FLAG: u32 = 0x0020_0000;
pub const K_IO_DISPLAY_MODE_VALID_FOR_HIRES_FLAG: u32 = 0x0080_0000;
pub const K_IO_DISPLAY_MODE_NATIVE_FLAG: u32 = 0x0200_0000;
/// `kIODetailedTimingValid` (`IOGraphicsTypes.h`, bit 31) in `IOTimingInformation::flags`.
pub const K_IO_TIMING_FLAG_VALID: u32 = 0x8000_0000;

pub const K_IO_DEFAULT_VBL_PERIOD_NS: u64 = 16_666_667;
pub const K_IO_DISPLAY_CONNECT_DEFAULT_FLAGS: u32 = 0x0000_0003;
pub const K_IO_GAMMA_SLOPE_UNITY_Q16: u64 = 0x0001_0000;

// ============================================================================
// IOFramebuffer FourCC Attributes
// ============================================================================

#[inline]
pub const fn fourcc(bytes: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*bytes)
}

pub const K_IO_ATTR_CRSR: u32 = fourcc(b"crsr");
pub const K_IO_ATTR_WSRV: u32 = fourcc(b"wsrv");
pub const K_IO_ATTR_MIRR: u32 = fourcc(b"mirr");
pub const K_IO_ATTR_WSCH: u32 = fourcc(b"wsch");
pub const K_IO_ATTR_WSED: u32 = fourcc(b"wsed");
pub const K_IO_ATTR_WSUP: u32 = fourcc(b"wsup");
pub const K_IO_ATTR_GSLR: u32 = fourcc(b"gslr");
pub const K_IO_ATTR_GSLG: u32 = fourcc(b"gslg");
pub const K_IO_ATTR_GSLB: u32 = fourcc(b"gslb");
pub const K_IO_ATTR_SOFT: u32 = fourcc(b"soft");
pub const K_IO_ATTR_DSTT: u32 = fourcc(b"dstt");
pub const K_IO_ATTR_VRR: u32 = fourcc(b"vrr?");
pub const K_IO_ATTR_FLGS: u32 = fourcc(b"flgs");
pub const K_IO_ATTR_DPLY: u32 = fourcc(b"dply");
pub const K_IO_ATTR_PWRD: u32 = fourcc(b"pwrd");
pub const K_IO_ATTR_PWRS: u32 = fourcc(b"pwrs");
pub const K_IO_ATTR_CLMS: u32 = fourcc(b"clms");
pub const K_IO_ATTR_VBLM: u32 = fourcc(b"vblm");
pub const K_IO_ATTR_CMOD: u32 = fourcc(b"cmod");
pub const K_IO_ATTR_HDCP: u32 = fourcc(b"hdcp");

// ============================================================================
// Exact Darwin 24 ABI Wire Struct Sizes & StdFBShmem_t C-Struct Offsets
// ============================================================================

pub const IO_DISPLAY_MODE_INFO_SIZE: usize = 36;
pub const IO_PIXEL_INFORMATION_SIZE: usize = 172;
pub const IO_PIXEL_INFORMATION_FORMAT_OFFSET: usize = 88;
pub const IO_PIXEL_INFORMATION_FORMAT_LEN: usize = 64;
pub const IO_DETAILED_TIMING_V2_SIZE: usize = 160;
pub const IO_DETAILED_TIMING_PIXEL_CLOCK_OFFSET: usize = 40;
pub const IO_TIMING_INFO_HEADER_SIZE: usize = 8;
pub const IO_FB_DISPLAY_MODE_DESC_SIZE: usize = 204;
pub const IO_FB_DISPLAY_MODE_DESC_TIMING_OFFSET: usize = 36;
pub const IO_FB_DISPLAY_MODE_DESC_DETAILED_OFFSET: usize = 44;
pub const IO_FB_DISPLAY_MODE_DESC_PIXEL_CLOCK_OFFSET: usize = 84;
pub const IO_HW_CURSOR_DESC_SIZE: usize = 104;
pub const IO_COLOR_ENTRY_SIZE: usize = 8;
pub const IO_GBOUNDS_SIZE: usize = 8;

pub const IO_32BPP_DIRECT_PIXELS: &str = "--------RRRRRRRRGGGGGGGGBBBBBBBB";

/// Authentic LP64 `StdFBShmem_t` (`IOGraphics/IOFramebufferShared.h`) byte offsets:
/// `cursorSema(0..4), frame(4..8), cursorShow(8), cursorObscured(9), shieldFlag(10), shielded(11),`
/// `saveRect(12..20), shieldRect(20..28), cursorLoc(28..32), cursorRect(32..40), oldCursorRect(40..48),`
/// `screenBounds(48..56), version(56..60), structSize(60..64), vblTime(64..72), vblDelta(72..80), vblCount(80..84)`.
pub const STD_FB_SHMEM_SIZE: usize = 240;
pub const STD_FB_SHMEM_CURSOR_OFFSET: usize = 236;
pub const STD_FB_SHMEM_OFF_CURSOR_SEMA: usize = 0;
pub const STD_FB_SHMEM_OFF_FRAME: usize = 4;
pub const STD_FB_SHMEM_OFF_CURSOR_SHOW: usize = 8;
pub const STD_FB_SHMEM_OFF_CURSOR_OBSCURED: usize = 9;
pub const STD_FB_SHMEM_OFF_SHIELD_FLAG: usize = 10;
pub const STD_FB_SHMEM_OFF_SHIELDED: usize = 11;
pub const STD_FB_SHMEM_OFF_SAVE_RECT: usize = 12;
pub const STD_FB_SHMEM_OFF_SHIELD_RECT: usize = 20;
pub const STD_FB_SHMEM_OFF_CURSOR_LOC: usize = 28;
pub const STD_FB_SHMEM_OFF_CURSOR_RECT: usize = 32;
pub const STD_FB_SHMEM_OFF_OLD_CURSOR_RECT: usize = 40;
pub const STD_FB_SHMEM_OFF_SCREEN_BOUNDS: usize = 48;
pub const STD_FB_SHMEM_OFF_VERSION: usize = 56;
pub const STD_FB_SHMEM_OFF_STRUCT_SIZE: usize = 60;
pub const STD_FB_SHMEM_OFF_VBL_TIME: usize = 64;
pub const STD_FB_SHMEM_OFF_VBL_DELTA: usize = 72;
pub const STD_FB_SHMEM_OFF_VBL_COUNT: usize = 80;
pub const STD_FB_SHMEM_OFF_HW_CURSOR_CAPABLE: usize = 200;
pub const STD_FB_SHMEM_OFF_HW_CURSOR_ACTIVE: usize = 201;
pub const STD_FB_SHMEM_OFF_CURSOR_SIZE: usize = 204;
pub const STD_FB_SHMEM_OFF_HOT_SPOT: usize = 220;
pub const STD_FB_SHMEM_CURSOR_META_SLOTS: usize = 4;

// ============================================================================
// EDID & Display Wrangler Constants
// ============================================================================

pub const EDID_BLOCK_SIZE: usize = 128;
pub const EDID_HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
pub const DISPLAY_MAX_BRIGHTNESS: u32 = 1024;
pub const DISPLAY_WRANGLER_MAX_POWER_STATE: u32 = 4;

// ============================================================================
// IOAcceleratorFamily2 Connect Types & Selectors
// ============================================================================

#[path = "consts_p65.rs"]
mod consts_p65;
pub use self::consts_p65::*;

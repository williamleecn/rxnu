//! Isolated macOS 15.2 ABI constants, selectors, FourCC attributes, struct sizes,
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
pub const K_IO_TIMING_FLAG_VALID: u32 = 0x0000_0001;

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
// Exact macOS 15.2 ABI Wire Struct Sizes & StdFBShmem_t C-Struct Offsets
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

pub const K_IOACCEL_REVISION: u32 = 2;

pub const K_IOACCEL_CONNECT_SURFACE: u32 = 0;
pub const K_IOACCEL_CONNECT_GL_CONTEXT: u32 = 1;
pub const K_IOACCEL_CONNECT_2D_CONTEXT: u32 = 2;
pub const K_IOACCEL_CONNECT_DISPLAY_PIPE: u32 = 4;
pub const K_IOACCEL_CONNECT_DEVICE: u32 = 5;
pub const K_IOACCEL_CONNECT_SHARED: u32 = 6;
pub const K_IOACCEL_CONNECT_CL_CONTEXT: u32 = 7;
pub const K_IOACCEL_CONNECT_COMMAND_QUEUE: u32 = 8;

/// `IGAccelSharedUserClient` selectors.
pub const K_IOACCEL_SHARED_NEW_RESOURCE: u32 = 0;
pub const K_IOACCEL_SHARED_DELETE_RESOURCE: u32 = 1;
pub const K_IOACCEL_SHARED_PAGE_OFF_RESOURCE: u32 = 2;
pub const K_IOACCEL_SHARED_GET_STATE: u32 = 3;
pub const K_IOACCEL_SHARED_CREATE_SHMEM: u32 = 7;
pub const K_IOACCEL_SHARED_DESTROY_SHMEM: u32 = 8;
pub const K_IOACCEL_SHARED_CREATE_MTLEVENT: u32 = 13;
pub const K_IOACCEL_SHARED_DESTROY_MTLEVENT: u32 = 14;

/// Intel Kaby Lake (`0x100..=0x107`) and Tiger Lake (`0x14..=0x1C`) SharedUserClient extensions.
pub const K_IOACCEL_KBL_EXT_0: u32 = 0x100;
pub const K_IOACCEL_KBL_EXT_1: u32 = 0x101;
pub const K_IOACCEL_KBL_EXT_2: u32 = 0x102;
pub const K_IOACCEL_KBL_EXT_3: u32 = 0x103;
pub const K_IOACCEL_KBL_EXT_4: u32 = 0x104;
pub const K_IOACCEL_KBL_EXT_5: u32 = 0x105;
pub const K_IOACCEL_KBL_EXT_6: u32 = 0x106;
pub const K_IOACCEL_KBL_EXT_7: u32 = 0x107;

pub const K_IOACCEL_TGL_EXT_0: u32 = 0x14;
pub const K_IOACCEL_TGL_EXT_1: u32 = 0x15;
pub const K_IOACCEL_TGL_EXT_2: u32 = 0x16;
pub const K_IOACCEL_TGL_EXT_3: u32 = 0x17;
pub const K_IOACCEL_TGL_EXT_4: u32 = 0x18;
pub const K_IOACCEL_TGL_EXT_5: u32 = 0x19;
pub const K_IOACCEL_TGL_EXT_6: u32 = 0x1A;
pub const K_IOACCEL_TGL_EXT_7: u32 = 0x1B;
pub const K_IOACCEL_TGL_EXT_8: u32 = 0x1C;

/// `IGAccelCommandQueue` selectors.
pub const K_IOACCEL_CMDQ_SET_NOTIFICATION_PORT: u32 = 0;
pub const K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS: u32 = 1;
pub const K_IOACCEL_CMDQ_SET_PRIORITY_AND_BACKGROUND: u32 = 2;

/// `IGAccelGLContext` / `IGAccel2DContext` / `IGAccelCLContext` selectors.
pub const K_IOACCEL_CTX_FINISH: u32 = 0;
pub const K_IOACCEL_CTX_SUBMIT_DATA_BUFFERS: u32 = 1;
pub const K_IOACCEL_CTX_RECLAIM_RESOURCES: u32 = 2;

/// `IGAccelDevice` selectors.
pub const K_IOACCEL_DEV_GET_CONFIG: u32 = 0;
pub const K_IOACCEL_DEV_GET_SURFACE_INFO: u32 = 1;
pub const K_IOACCEL_DEV_GET_NAME: u32 = 2;

/// `IOAccelDisplayPipeUserClient2` selectors.
pub const K_IOACCEL_PIPE_SET_TRANSACTION: u32 = 0;
pub const K_IOACCEL_PIPE_GET_CAPABILITY: u32 = 1;
pub const K_IOACCEL_PIPE_SET_VBL_ENABLE: u32 = 2;

/// `IOAccelSurface` selectors.
pub const K_IOACCEL_SURF_SET_ID_MODE: u32 = 0;
pub const K_IOACCEL_SURF_SET_SHAPE: u32 = 1;
pub const K_IOACCEL_SURF_FLUSH: u32 = 2;
pub const K_IOACCEL_SURF_READ_LOCK_OPTIONS: u32 = 3;

/// `IOAccelNewResourceArgs.type` values.
pub const K_IOACCEL_RES_TYPE_BUFFER: u32 = 0x00;
pub const K_IOACCEL_RES_TYPE_TEXTURE: u32 = 0x01;
pub const K_IOACCEL_RES_TYPE_IOSURFACE: u32 = 0x82;

pub const K_IOACCEL_FENCE_NOTIFY_ID: i32 = 0x1000_0002;
pub const K_IOACCEL_GPU_VA_BASE: u64 = 0x0000_0010_0000_0000;
pub const K_IOACCEL_MAX_SHMEM_BYTES: usize = 16 * 1024 * 1024;

// ============================================================================
// IOHIDSystem Connect Types (`IOHIDTypes.h`), EvOffsets + EvGlobals & Selectors
// ============================================================================

/// `kIOHIDServerConnectType = 0` (`IOHIDUserClient` — exclusive `WindowServer` `EvGlobals` mapping!).
pub const K_IOHID_SERVER_CONNECT_TYPE: u32 = 0;
/// `kIOHIDParamConnectType = 1` (`IOHIDParamUserClient` — HID parameters & settings).
pub const K_IOHID_PARAM_CONNECT_TYPE: u32 = 1;
/// Backwards-compatible alias for `K_IOHID_SERVER_CONNECT_TYPE` (`0`).
pub const K_IOHID_USER_CONNECT_TYPE: u32 = K_IOHID_SERVER_CONNECT_TYPE;
/// `kIOHIDQueueConnectType = 2`.
pub const K_IOHID_QUEUE_CONNECT_TYPE: u32 = 2;
/// `kIOHIDEventSystemConnectType = 3` (`hidd` / `SkyLight` `IOHIDEventSystem` connection).
pub const K_IOHID_EVENT_SYSTEM_CONNECT_TYPE: u32 = 3;

pub const K_IOHID_GLOBAL_MEMORY: u32 = 0;
pub const K_IOHID_EVENT_NOTIFY_ID: i32 = 0x64;
pub const K_IOHID_CURRENT_SHMEM_VERSION: u32 = 4;

/// Leading `EvOffsets` header (`evGlobalsOffset` at `0`, `evShmemOffset` at `4`).
pub const EV_OFFSETS_SIZE: usize = 8;
pub const EV_OFFSETS_OFF_GLOBALS: usize = 0;
pub const EV_OFFSETS_OFF_SHMEM: usize = 4;

/// Authentic macOS 15.2 LP64 `IOHIDShared.h` `EvOffsets(8) + EvGlobals(224) + lleq[80 * 96]` (`7,912` bytes).
pub const EV_GLOBALS_RING_CAPACITY: usize = 80;
pub const NX_EQ_ELEMENT_SIZE: usize = 96;
pub const EV_GLOBALS_HEADER_SIZE: usize = 232;
pub const EV_GLOBALS_TOTAL_BYTES: usize =
    EV_GLOBALS_HEADER_SIZE + EV_GLOBALS_RING_CAPACITY * NX_EQ_ELEMENT_SIZE;
/// 4 pages = 16 KiB backing buffer for `EvOffsets` + `EvGlobals`.
pub const EV_GLOBALS_PAGES: usize = 4;

/// `EvGlobals` field offsets relative to the start of the mapped page (`EvOffsets` = bytes `0..8`, `evg = +8`).
pub const EV_GLOBALS_OFF_CURSOR_SEMA: usize = 8;
pub const EV_GLOBALS_OFF_ENUM: usize = 12;
pub const EV_GLOBALS_OFF_BUTTONS: usize = 16;
pub const EV_GLOBALS_OFF_EVENT_FLAGS: usize = 20;
pub const EV_GLOBALS_OFF_CURSOR_LOC: usize = 24;
pub const EV_GLOBALS_OFF_WORK_BOUNDS: usize = 36;
pub const EV_GLOBALS_OFF_BOUNDS_MINX: usize = 44;
pub const EV_GLOBALS_OFF_BOUNDS_MAXX: usize = 46;
pub const EV_GLOBALS_OFF_BOUNDS_MINY: usize = 48;
pub const EV_GLOBALS_OFF_BOUNDS_MAXY: usize = 50;
pub const EV_GLOBALS_OFF_VERSION: usize = 56;
pub const EV_GLOBALS_OFF_STRUCT_SIZE: usize = 60;
pub const EV_GLOBALS_OFF_CURSOR_X: usize = 64;
pub const EV_GLOBALS_OFF_CURSOR_Y: usize = 68;
pub const EV_GLOBALS_OFF_TOTAL_ENQUEUED: usize = 104;
pub const EV_GLOBALS_OFF_RING_CAPACITY: usize = 112;
pub const EV_GLOBALS_OFF_RING_OFFSET: usize = 116;
pub const EV_GLOBALS_OFF_DONT_WANT_COALESCE: usize = 188;
pub const EV_GLOBALS_OFF_MOVED_MASK: usize = 192;
pub const EV_GLOBALS_OFF_EVENT_HEAD: usize = 220;
pub const EV_GLOBALS_OFF_EVENT_TAIL: usize = 224;
pub const EV_GLOBALS_OFF_EVENT_LAST: usize = 228;

pub const NX_EQ_OFF_NEXT: usize = 0;
pub const NX_EQ_OFF_SEMA: usize = 4;
pub const NX_EQ_OFF_TYPE: usize = 8;
pub const NX_EQ_OFF_X: usize = 12;
pub const NX_EQ_OFF_Y: usize = 16;
pub const NX_EQ_OFF_TIMESTAMP_NS: usize = 20;
pub const NX_EQ_OFF_FLAGS: usize = 28;
pub const NX_EQ_OFF_WINDOW: usize = 32;
pub const NX_EQ_OFF_SERVICE_ID: usize = 36;
pub const NX_EQ_OFF_EXT_PID: usize = 44;
pub const NX_EQ_OFF_DATA0: usize = 48;
pub const NX_EQ_OFF_DATA1: usize = 56;
pub const NX_EQ_OFF_KEYBOARD_TYPE: usize = 64;
pub const NX_EQ_OFF_UNI_CHAR: usize = 80;
pub const NX_EQ_MAX_UNI_CHARS: usize = 8;

pub const NX_NULLEVENT: u32 = 0;
pub const NX_LMOUSEDOWN: u32 = 1;
pub const NX_LMOUSEUP: u32 = 2;
pub const NX_RMOUSEDOWN: u32 = 3;
pub const NX_RMOUSEUP: u32 = 4;
pub const NX_MOUSEMOVED: u32 = 5;
pub const NX_LMOUSEDRAGGED: u32 = 6;
pub const NX_RMOUSEDRAGGED: u32 = 7;
pub const NX_KEYDOWN: u32 = 10;
pub const NX_KEYUP: u32 = 11;
pub const NX_FLAGSCHANGED: u32 = 12;
pub const NX_SYSDEFINED: u32 = 14;
pub const NX_SCROLLWHEEL: u32 = 22;

pub const NX_DEVICELCTLKEYMASK: u32 = 0x0000_0001;
pub const NX_DEVICELSHIFTKEYMASK: u32 = 0x0000_0002;
pub const NX_DEVICERSHIFTKEYMASK: u32 = 0x0000_0004;
pub const NX_DEVICELCMDKEYMASK: u32 = 0x0000_0008;
pub const NX_DEVICERCMDKEYMASK: u32 = 0x0000_0010;
pub const NX_DEVICELALTKEYMASK: u32 = 0x0000_0020;
pub const NX_DEVICERALTKEYMASK: u32 = 0x0000_0040;
pub const NX_NONCOALSESCEDMASK: u32 = 0x0000_0100;
pub const NX_DEVICERCTLKEYMASK: u32 = 0x0000_2000;

pub const NX_ALPHASHIFTMASK: u32 = 0x0001_0000;
pub const NX_SHIFTMASK: u32 = 0x0002_0000;
pub const NX_CONTROLMASK: u32 = 0x0004_0000;
pub const NX_ALTERNATEMASK: u32 = 0x0008_0000;
pub const NX_COMMANDMASK: u32 = 0x0010_0000;
pub const NX_NUMERICPADMASK: u32 = 0x0020_0000;
pub const NX_SECONDARYFNMASK: u32 = 0x0080_0000;

pub const K_KEYBOARD_ANSI: u32 = 40;
pub const K_IOHID_SET_CURSOR_POSITION: u32 = 1;
pub const K_IOHID_SET_GLOBAL_EVENT_FLAGS: u32 = 2;
pub const IOHID_POST_EVENT_DATA_SIZE: usize = 72;

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_WHEEL: u16 = 0x08;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

/// Authentic macOS 15.2 `IOHIDUserClient` (`IOKit.framework` `0x35df2..0x368b0`) external selectors `0..=14`.
pub const K_IOHID_UC_EXT_CREATE_SHMEM: u32 = 0;
pub const K_IOHID_UC_CREATE_SHMEM: u32 = K_IOHID_UC_EXT_CREATE_SHMEM;
pub const K_IOHID_UC_EXT_SET_EVENTS_ENABLE: u32 = 1;
pub const K_IOHID_UC_EXT_SET_CURSOR_ENABLE: u32 = 2;
pub const K_IOHID_UC_EXT_POST_EVENT: u32 = 3;
pub const K_IOHID_UC_EXT_SET_FIXED_MOUSE_LOCATION: u32 = 4;
pub const K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM: u32 = 5;
pub const K_IOHID_UC_GET_EVENT_STATUS: u32 = K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM;
pub const K_IOHID_UC_EXT_SET_MOUSE_LOCATION: u32 = 6;
pub const K_IOHID_UC_SET_CURSOR_BOUNDS: u32 = K_IOHID_UC_EXT_SET_MOUSE_LOCATION;
pub const K_IOHID_UC_EXT_REGISTER_VIRTUAL_DISPLAY: u32 = 7;
pub const K_IOHID_UC_EXT_UNREGISTER_VIRTUAL_DISPLAY: u32 = 8;
pub const K_IOHID_UC_EXT_SET_VIRTUAL_DISPLAY_BOUNDS: u32 = 9;
pub const K_IOHID_UC_EXT_GET_ACTIVITY_STATE: u32 = 10;
pub const K_IOHID_UC_EXT_OPEN: u32 = 11;
pub const K_IOHID_UC_EXT_SET_ONSCREEN_CURSOR_BOUNDS: u32 = 12;
pub const K_IOHID_UC_EXT_CLOSE: u32 = 13;
pub const K_IOHID_UC_POP_EVENT: u32 = 14;

pub const K_IOHID_PARAM_GET: u32 = 0;
pub const K_IOHID_PARAM_SET: u32 = 1;

pub const HID_DEFAULT_BOUNDS_W: i16 = 1280;
pub const HID_DEFAULT_BOUNDS_H: i16 = 800;
pub const HID_DEFAULT_ABS_MAX: i32 = 32767;

// ============================================================================
// Synthetic Physical Address Seed for Host Unit Tests
// ============================================================================

pub const SYNTHETIC_SHMEM_PA_BASE: u64 = 0x0000_0002_0000_0000;

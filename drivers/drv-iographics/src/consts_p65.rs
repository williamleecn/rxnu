#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `consts.rs`.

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

/// Authentic Darwin 24 LP64 `IOHIDShared.h` `EvOffsets(8) + EvGlobals(224) + lleq[80 * 96]` (`7,912` bytes).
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
pub const NX_EQ_OFF_SCROLL_FIXED_DELTA3: usize = 64;
pub const NX_EQ_OFF_SCROLL_POINT_DELTA1: usize = 68;
pub const NX_EQ_OFF_SCROLL_POINT_DELTA2: usize = 72;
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
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

/// Authentic Darwin 24 `IOHIDUserClient` (`IOKit.framework` `0x35df2..0x368b0`) external selectors `0..=14`.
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
// ============================================================================
// Phase 150 (Wave 25 Track 4): IOGraphicsTypes.h & IOSurfaceTypes.h Parity
// ============================================================================

/// Extended `IOFramebuffer` Display Mode Flags (`IOGraphicsTypes.h`).
/// Note: `VALID`, `SAFE`, `DEFAULT`, `ALWAYS_SHOW`, `VALID_FOR_MIRRORING`,
/// `VALID_FOR_HIRES`, and `NATIVE` are defined in `consts.rs`.
pub const K_IO_DISPLAY_MODE_NOT_RESIZE_FLAG: u32 = 0x0000_0010;
pub const K_IO_DISPLAY_MODE_REQUIRES_PAN_FLAG: u32 = 0x0000_0020;
pub const K_IO_DISPLAY_MODE_INTERLACED_FLAG: u32 = 0x0000_0040;
pub const K_IO_DISPLAY_MODE_NEVER_SHOW_FLAG: u32 = 0x0000_0080;
pub const K_IO_DISPLAY_MODE_SIMULSCAN_FLAG: u32 = 0x0000_0100;
pub const K_IO_DISPLAY_MODE_NOT_PRESET_FLAG: u32 = 0x0000_0200;
pub const K_IO_DISPLAY_MODE_BUILT_IN_FLAG: u32 = 0x0000_0400;
pub const K_IO_DISPLAY_MODE_STRETCHED_FLAG: u32 = 0x0000_0800;
pub const K_IO_DISPLAY_MODE_NOT_GRAPHICS_QUALITY_FLAG: u32 = 0x0000_1000;
pub const K_IO_DISPLAY_MODE_VALIDATE_AGAINST_DISPLAY_FLAG: u32 = 0x0000_2000;
pub const K_IO_DISPLAY_MODE_TELEVISION_FLAG: u32 = 0x0010_0000;
pub const K_IO_DISPLAY_MODE_ACCELERATOR_BACKED_FLAG: u32 = 0x0040_0000;
pub const K_IO_DISPLAY_MODE_VALID_FOR_AIRPLAY_FLAG: u32 = 0x0100_0000;

/// Extended `IOSurface` / CoreVideo Pixel Format FourCCs (`IOSurfaceTypes.h` / `CVPixelBuffer.h`).
/// Note: `K_IOSURFACE_PIXEL_FORMAT_{BGRA,RGBA,ARGB}` are defined in `iosurface_create_spec.rs`.
pub const K_CV_PIXEL_FORMAT_32_ARGB: u32 = 0x0000_0020;
pub const K_IOSURFACE_PIXEL_FORMAT_ABGR: u32 = 0x4142_4752; // 'ABGR'
pub const K_IOSURFACE_PIXEL_FORMAT_W30R: u32 = 0x7733_3072; // 'w30r' 10-bit RGB
pub const K_IOSURFACE_PIXEL_FORMAT_L10R: u32 = 0x6C31_3072; // 'l10r' 10-bit RGB
pub const K_IOSURFACE_PIXEL_FORMAT_RGHA: u32 = 0x5247_6841; // 'RGhA' 64-bit float16 RGBA
pub const K_IOSURFACE_PIXEL_FORMAT_RGFA: u32 = 0x5247_6641; // 'RGfA' 128-bit float32 RGBA
pub const K_IOSURFACE_PIXEL_FORMAT_420V: u32 = 0x3432_3076; // '420v' NV12 video-range
pub const K_IOSURFACE_PIXEL_FORMAT_420F: u32 = 0x3432_3066; // '420f' NV12 full-range
pub const K_IOSURFACE_PIXEL_FORMAT_2VUY: u32 = 0x3276_7579; // '2vuy' YUV422
pub const K_IOSURFACE_PIXEL_FORMAT_L008: u32 = 0x4C30_3038; // 'L008' 8-bit luma

/// Returns the bytes per element for a known `IOSurface` / CoreVideo pixel format FourCC.
/// For bi-planar 4:2:0 formats (`'420v'`, `'420f'`), returns plane 0 (luma) bytes per element (`1`).
#[inline]
pub const fn iosurface_pixel_format_bytes_per_element(fourcc: u32) -> Option<u32> {
    match fourcc {
        crate::K_IOSURFACE_PIXEL_FORMAT_BGRA
        | crate::K_IOSURFACE_PIXEL_FORMAT_RGBA
        | crate::K_IOSURFACE_PIXEL_FORMAT_ARGB
        | K_CV_PIXEL_FORMAT_32_ARGB
        | K_IOSURFACE_PIXEL_FORMAT_ABGR
        | K_IOSURFACE_PIXEL_FORMAT_W30R
        | K_IOSURFACE_PIXEL_FORMAT_L10R => Some(4),
        K_IOSURFACE_PIXEL_FORMAT_RGHA => Some(8),
        K_IOSURFACE_PIXEL_FORMAT_RGFA => Some(16),
        K_IOSURFACE_PIXEL_FORMAT_2VUY => Some(2),
        K_IOSURFACE_PIXEL_FORMAT_420V
        | K_IOSURFACE_PIXEL_FORMAT_420F
        | K_IOSURFACE_PIXEL_FORMAT_L008 => Some(1),
        _ => None,
    }
}

/// Returns the plane count for an `IOSurface` / CoreVideo pixel format FourCC.
#[inline]
pub const fn iosurface_pixel_format_plane_count(fourcc: u32) -> usize {
    match fourcc {
        K_IOSURFACE_PIXEL_FORMAT_420V | K_IOSURFACE_PIXEL_FORMAT_420F => 2,
        _ => 1,
    }
}

/// Additional `IOFramebuffer` Connection Attribute FourCCs (`IOGraphicsTypes.h`).
/// Note: `vblm`, `clms`, `hdcp`, `mirr`, `pwrd`, and `pwrs` are defined in `consts.rs`.
pub const K_IO_ATTR_PWR: u32 = 0x7077_7220;  // 'pwr ' power state
pub const K_IO_ATTR_MIR: u32 = 0x206D_6972;  // ' mir' mirror
pub const K_IO_ATTR_DITH: u32 = 0x6469_7468; // 'dith' dithering
pub const K_IO_ATTR_CSWI: u32 = 0x6373_7769; // 'cswi' cursor switch
pub const K_IO_ATTR_GSLC: u32 = 0x6773_6C63; // 'gslc' gamma slice

/// `IOFramebuffer` Power States (`IOGraphicsTypes.h`).
pub const K_IOFB_POWER_STATE_OFF: u32 = 0;
pub const K_IOFB_POWER_STATE_DOZE: u32 = 1;
pub const K_IOFB_POWER_STATE_ON: u32 = 2;

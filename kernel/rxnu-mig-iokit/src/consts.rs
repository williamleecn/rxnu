//! Darwin Mach & IOKit MIG Routine Identifiers and Complete `IOReturn` Status Encoding.
//!
//! Parity target: Apple XNU `xnu-12377.121.6`:
//! - `iokit/IOKit/IOReturn.h` (`sys_iokit`, `sub_iokit_*`, `kIOReturn*`)
//! - `osfmk/mach/{mach_host,host_priv,mach_port,task,thread_act,vm_map,mach_vm,mach_voucher}.defs`
//! - `osfmk/device/device.defs`

pub const MIG_IOKIT_OBJECT_CONFORMS_TO: i32 = 2801;
pub const MIG_IOKIT_ITERATOR_NEXT: i32 = 2802;
pub const MIG_IOKIT_ITERATOR_RESET: i32 = 2803;
pub const MIG_IOKIT_GET_MATCHING_SERVICES: i32 = 2804;
pub const MIG_IOKIT_REGISTRY_ENTRY_FROM_PATH: i32 = 2809;
pub const MIG_IOKIT_CONNECT_MAP_SHARED_MEMORY: i32 = 2815;
pub const MIG_IOKIT_SERVICE_OPEN: i32 = 2862;
pub const MIG_IOKIT_SERVICE_CLOSE: i32 = 2816;
pub const MIG_IOKIT_CONNECT_GET_SERVICE: i32 = 2817;
pub const MIG_IOKIT_CONNECT_ADD_CLIENT: i32 = 2820;
pub const MIG_IOKIT_CONNECT_SET_PROPERTIES: i32 = 2821;
pub const MIG_IOKIT_REGISTRY_ENTRY_SET_PROPERTIES: i32 = 2828;
pub const MIG_IOKIT_CATALOG_MODULE_LOADED: i32 = 2840;
pub const MIG_IOKIT_CATALOG_RESET: i32 = 2841;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PARENT_ENTRY: i32 = 2814;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ENTRY: i32 = 2813;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE: i32 = 2844;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_LOCATION_IN_PLANE: i32 = 2854;
pub const MIG_IOKIT_GET_MATCHING_SERVICES_OOL: i32 = 2857;
pub const MIG_IOKIT_OBJECT_GET_SUPERCLASS: i32 = 2860;
pub const MIG_IOKIT_OBJECT_GET_BUNDLE_IDENTIFIER: i32 = 2861;
pub const MIG_IOKIT_SERVICE_OPEN_EXTENDED: i32 = 2862;
pub const MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK: i32 = 2863;
pub const MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK: i32 = 2864;
pub const MIG_IOKIT_CONNECT_METHOD: i32 = 2865;
pub const MIG_IOKIT_CONNECT_ASYNC_METHOD: i32 = 2866;
pub const MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64: i32 = 2867;
pub const MIG_IOKIT_SERVICE_ADD_INTEREST_NOTIFICATION_64: i32 = 2869;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_ID: i32 = 2871;
pub const MIG_IOKIT_CONNECT_METHOD_VAR_OUTPUT: i32 = 2872;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN: i32 = 2878;
pub const MIG_IOKIT_GET_MATCHING_SERVICES_BIN: i32 = 2881;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_BIN: i32 = 2882;
pub const MIG_IOKIT_SERVICE_ADD_NOTIFICATION_BIN: i32 = 2883;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_OOL: i32 = 2858;
pub const MIG_IOKIT_DEVICE_TREE_ENTRY_EXISTS_WITH_NAME: i32 = 2887;
pub const MIG_HOST_INFO: i32 = 200;
pub const MIG_HOST_KERNEL_VERSION: i32 = 201;
pub const MIG_HOST_PAGE_SIZE: i32 = 202;
pub const MIG_HOST_PROCESSOR_INFO: i32 = 204;
pub const MIG_PROCESSOR_SET_DEFAULT: i32 = 213;
pub const MIG_PROCESSOR_SET_STATISTICS: i32 = 4000;
pub const MIG_PROCESSOR_SET_TASKS: i32 = 4005;
pub const MIG_PROCESSOR_SET_THREADS: i32 = 4006;
pub const MIG_PROCESSOR_SET_INFO: i32 = 4009;
pub const MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR: i32 = 4010;
pub const MIG_HOST_GET_IO_MAIN: i32 = 205;
pub const MIG_HOST_GET_CLOCK_SERVICE: i32 = 206;
pub const MIG_HOST_STATISTICS: i32 = 216;
pub const MIG_HOST_REQUEST_NOTIFICATION: i32 = 217;
pub const MIG_HOST_STATISTICS64: i32 = 219;
pub const MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG: i32 = 225;
pub const MIG_BOOTSTRAP_REGISTER: i32 = 404;
pub const MIG_BOOTSTRAP_LOOK_UP: i32 = 405;
pub const MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP: i32 = 439;
pub const MIG_HOST_GET_BOOT_INFO: i32 = 400;
pub const MIG_HOST_REBOOT: i32 = 401;
pub const MIG_HOST_PROCESSORS: i32 = 407;
pub const MIG_HOST_GET_CLOCK_CONTROL: i32 = 408;
pub const MIG_HOST_GET_SPECIAL_PORT: i32 = 412;
pub const MIG_HOST_PROCESSOR_SETS: i32 = 419;
pub const MIG_HOST_PROCESSOR_SET_PRIV: i32 = 420;
pub const MIG_CLOCK_GET_TIME: i32 = 1000;
pub const MIG_CLOCK_GET_ATTRIBUTES: i32 = 1001;
pub const MIG_MACH_PORT_NAMES: i32 = 3200;
pub const MIG_MACH_PORT_TYPE: i32 = 3201;
pub const MIG_MACH_PORT_RENAME: i32 = 3202;
pub const MIG_MACH_PORT_ALLOCATE_NAME: i32 = 3203;
pub const MIG_MACH_PORT_ALLOCATE: i32 = 3204;
pub const MIG_MACH_PORT_DESTROY: i32 = 3205;
pub const MIG_MACH_PORT_DEALLOCATE: i32 = 3206;
pub const MIG_MACH_PORT_GET_REFS: i32 = 3207;
pub const MIG_MACH_PORT_MOD_REFS: i32 = 3208;
pub const MIG_MACH_PORT_PEEK: i32 = 3209;
pub const MIG_MACH_PORT_SET_MSCOUNT: i32 = 3210;
pub const MIG_MACH_PORT_REQUEST_NOTIFICATION: i32 = 3213;
pub const MIG_MACH_PORT_INSERT_RIGHT: i32 = 3214;
pub const MIG_MACH_PORT_EXTRACT_RIGHT: i32 = 3215;
pub const MIG_MACH_PORT_SET_SEQNO: i32 = 3216;
pub const MIG_MACH_PORT_GET_ATTRIBUTES: i32 = 3217;
pub const MIG_MACH_PORT_SET_ATTRIBUTES: i32 = 3218;
pub const MIG_MACH_PORT_INSERT_MEMBER: i32 = 3222;
pub const MIG_MACH_PORT_EXTRACT_MEMBER: i32 = 3223;
pub const MIG_MACH_PORT_GET_CONTEXT: i32 = 3228;
pub const MIG_MACH_PORT_CONSTRUCT: i32 = 3229;
pub const MIG_MACH_PORT_DESTRUCT: i32 = 3230;
pub const MIG_MACH_PORT_GUARD: i32 = 3231;
pub const MIG_MACH_PORT_UNGUARD: i32 = 3232;
pub const MIG_TASK_TERMINATE: i32 = 3401;
pub const MIG_TASK_THREADS: i32 = 3402;
pub const MIG_TASK_INFO: i32 = 3405;
pub const MIG_TASK_SET_INFO: i32 = 3406;
pub const MIG_TASK_SUSPEND: i32 = 3407;
pub const MIG_TASK_RESUME: i32 = 3408;
pub const MIG_TASK_GET_SPECIAL_PORT: i32 = 3409;
pub const MIG_TASK_SET_SPECIAL_PORT: i32 = 3410;
pub const MIG_THREAD_CREATE: i32 = 3411;
pub const MIG_THREAD_CREATE_RUNNING: i32 = 3412;
pub const MIG_TASK_SET_EXCEPTION_PORTS: i32 = 3413;
pub const MIG_TASK_GET_EXCEPTION_PORTS: i32 = 3414;
pub const MIG_TASK_SWAP_EXCEPTION_PORTS: i32 = 3415;
pub const MIG_SEMAPHORE_CREATE: i32 = 3418;
pub const MIG_SEMAPHORE_DESTROY: i32 = 3419;
pub const MIG_TASK_POLICY_SET: i32 = 3420;
pub const MIG_TASK_POLICY_GET: i32 = 3421;
pub const MIG_TASK_GET_MACH_VOUCHER: i32 = 3439;
pub const MIG_TASK_SET_MACH_VOUCHER: i32 = 3440;
pub const MIG_TASK_SWAP_MACH_VOUCHER: i32 = 3441;
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS: i32 = 3444;
pub const MIG_TASK_INSPECT: i32 = 3452;
pub const MIG_TASK_IS_SELF: i32 = 3455;
pub const MIG_TASK_DYLD_INFO_NOTIFY_REGISTER: i32 = 3456;
pub const MIG_THREAD_TERMINATE: i32 = 3600;
pub const MIG_THREAD_GET_STATE: i32 = 3603;
pub const MIG_THREAD_SET_STATE: i32 = 3604;
pub const MIG_THREAD_SUSPEND: i32 = 3605;
pub const MIG_THREAD_RESUME: i32 = 3606;
pub const MIG_THREAD_ABORT: i32 = 3607;
pub const MIG_THREAD_ABORT_SAFELY: i32 = 3608;
pub const MIG_THREAD_GET_SPECIAL_PORT: i32 = 3610;
pub const MIG_THREAD_SET_SPECIAL_PORT: i32 = 3611;
pub const MIG_THREAD_INFO: i32 = 3612;
pub const MIG_THREAD_POLICY: i32 = 3616;
pub const MIG_THREAD_POLICY_SET: i32 = 3617;
pub const MIG_THREAD_POLICY_GET: i32 = 3618;
pub const MIG_THREAD_SET_POLICY: i32 = 3624;
pub const MIG_THREAD_GET_MACH_VOUCHER: i32 = 3625;
pub const MIG_THREAD_SET_MACH_VOUCHER: i32 = 3626;
pub const MIG_THREAD_SWAP_MACH_VOUCHER: i32 = 3627;
pub const MIG_THREAD_CONVERT_THREAD_STATE: i32 = 3628;
pub const MIG_MACH_VM_ALLOCATE: i32 = 4800;
pub const MIG_MACH_VM_DEALLOCATE: i32 = 4801;
pub const MIG_MACH_VM_PROTECT: i32 = 4802;
pub const MIG_MACH_VM_INHERIT: i32 = 4803;
pub const MIG_MACH_VM_READ: i32 = 4804;
pub const MIG_MACH_VM_READ_LIST: i32 = 4805;
pub const MIG_MACH_VM_WRITE: i32 = 4806;
pub const MIG_MACH_VM_COPY: i32 = 4807;
pub const MIG_MACH_VM_READ_OVERWRITE: i32 = 4808;
pub const MIG_MACH_VM_MSYNC: i32 = 4809;
pub const MIG_MACH_VM_BEHAVIOR_SET: i32 = 4810;
pub const MIG_MACH_VM_MAP: i32 = 4811;
pub const MIG_MACH_VM_MACHINE_ATTRIBUTE: i32 = 4812;
pub const MIG_MACH_VM_REMAP: i32 = 4813;
pub const MIG_MACH_VM_PAGE_QUERY: i32 = 4814;
pub const MIG_MACH_VM_REGION_RECURSE: i32 = 4815;
pub const MIG_MACH_VM_REGION: i32 = 4816;
pub const MIG_MACH_MAKE_MEMORY_ENTRY: i32 = 4817;
pub const MIG_MACH_VM_PURGABLE_CONTROL: i32 = 4818;
pub const MIG_MACH_VM_PAGE_INFO: i32 = 4819;
pub const MIG_MACH_VM_PAGE_RANGE_QUERY: i32 = 4820;
pub const MIG_MACH_VM_REMAP_NEW: i32 = 4821;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE: i32 = 4822;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH: i32 = 4823;
pub const MIG_MACH_VM_RANGE_CREATE: i32 = 4825;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE: i32 = 4826;
pub const MIG_MACH_VM_UPDATE_POINTERS_WITH_REMOTE_TAGS: i32 = 4827;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_QUERY: i32 = 4828;
pub const MIG_MACH_VM_REALLOCATE: i32 = 4829;
pub const MIG_MACH_VM_WIRE_EXTERNAL: i32 = 416;
pub const MIG_HOST_CREATE_MACH_VOUCHER: i32 = 222;
pub const MIG_HOST_EXTRACT_ATTR_RECIPE_TRAP: u32 = 72;
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT: i32 = 5400;
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: i32 = 5401;
pub const MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES: i32 = 5402;
pub const MIG_MACH_VOUCHER_ATTR_COMMAND: i32 = 5403;
pub const MIG_MACH_VOUCHER_DEBUG_INFO: i32 = 5404;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR: i32 = 2813;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PARENT_ITERATOR: i32 = 2814;
pub const MIG_IOKIT_SERVICE_REQUEST_PROBE: i32 = 2842;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_XNU25: i32 = 2844;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_OOL_XNU25: i32 = 2858;
pub const MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_BIN_XNU25: i32 = 2882;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN_BUF: i32 = 2888;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTY_BIN_BUF: i32 = 2889;
pub const MIG_VM_REGION: i32 = 3800;
pub const MIG_VM_INHERIT: i32 = 3804;
pub const MIG_VM_READ: i32 = 3805;
pub const MIG_VM_WRITE: i32 = 3807;
pub const MIG_VM_COPY: i32 = 3808;
pub const MIG_VM_READ_OVERWRITE: i32 = 3809;
pub const MIG_VM_MSYNC: i32 = 3810;
pub const MIG_VM_BEHAVIOR_SET: i32 = 3811;
pub const MIG_VM_MAP: i32 = 3812;
pub const MIG_VM_MACHINE_ATTRIBUTE: i32 = 3813;
pub const MIG_VM_REMAP: i32 = 3814;
pub const MIG_VM_REGION_RECURSE: i32 = 3821;
pub const MIG_VM_REGION_RECURSE_64: i32 = 3822;
pub const MIG_VM_REGION_64: i32 = 3824;
pub const MIG_MACH_MAKE_MEMORY_ENTRY_64_VM: i32 = 3825;
pub const MIG_VM_MAP_64: i32 = 3826;
pub const MIG_VM_PURGABLE_CONTROL: i32 = 3830;
pub const MIG_VM_MAP_EXEC_LOCKDOWN: i32 = 3831;
pub const MIG_VM_REMAP_NEW: i32 = 3832;
pub const MIG_VM_REALLOCATE: i32 = 3833;
pub const MIG_DIRHELPER_CREATE_USER_LOCAL: i32 = 47213;

pub const IO_STRUCT_INBAND_MAX: usize = 4096;
pub const IO_SCALAR_INBAND_MAX: usize = 16;

/// Trailing payload lengths after `memory_type`/`notification_type` distinguishing
/// Apple `#pragma pack(4)` wire layouts from legacy 8-byte-padded request packets.
pub(crate) const MIG_2863_TAIL_PACKED_BYTES: usize = 20;
pub(crate) const MIG_2863_TAIL_PADDED_BYTES: usize = 24;
pub(crate) const MIG_2864_TAIL_PACKED_BYTES: usize = 8;
pub(crate) const MIG_2864_TAIL_PADDED_BYTES: usize = 12;
pub(crate) const MIG_2867_TAIL_PACKED_BYTES: usize = 8;
pub(crate) const MIG_2867_TAIL_PADDED_BYTES: usize = 12;
pub(crate) const MIG_2863_REPLY_PACKED_BYTES: usize = 52;
pub(crate) const MIG_2863_REPLY_PADDED_BYTES: usize = 56;
pub(crate) const MIG_2871_REPLY_PACKED_BYTES: usize = 44;
pub(crate) const MIG_2871_REPLY_PADDED_BYTES: usize = 48;

// ---------------------------------------------------------------------------
// Darwin 25 `iokit/IOKit/IOReturn.h` Error Encoding & Complete `kIOReturn*`
// ---------------------------------------------------------------------------

/// `err_system(x)`: encodes the 6-bit Mach error system field (`bits 31..26`).
#[inline]
pub const fn err_system(x: u32) -> u32 {
    (x & 0x3f) << 26
}

/// `err_sub(x)`: encodes the 12-bit Mach error subsystem field (`bits 25..14`).
#[inline]
pub const fn err_sub(x: i32) -> u32 {
    ((x as u32) & 0xfff) << 14
}

/// `err_get_system(err)`: extracts the 6-bit Mach error system field.
#[inline]
pub const fn err_get_system(err: i32) -> u32 {
    ((err as u32) >> 26) & 0x3f
}

/// `err_get_sub(err)`: extracts the 12-bit Mach error subsystem field.
#[inline]
pub const fn err_get_sub(err: i32) -> u32 {
    ((err as u32) >> 14) & 0xfff
}

/// `err_get_code(err)`: extracts the 14-bit Mach error code field.
#[inline]
pub const fn err_get_code(err: i32) -> u32 {
    (err as u32) & 0x3fff
}

/// `sys_iokit = err_system(0x38)` (`0xe000_0000`).
pub const SYS_IOKIT: u32 = err_system(0x38);

pub const SUB_IOKIT_COMMON: u32 = err_sub(0);
pub const SUB_IOKIT_USB: u32 = err_sub(1);
pub const SUB_IOKIT_FIREWIRE: u32 = err_sub(2);
pub const SUB_IOKIT_BLOCK_STORAGE: u32 = err_sub(4);
pub const SUB_IOKIT_GRAPHICS: u32 = err_sub(5);
pub const SUB_IOKIT_NETWORK: u32 = err_sub(6);
pub const SUB_IOKIT_BLUETOOTH: u32 = err_sub(8);
pub const SUB_IOKIT_PMU: u32 = err_sub(9);
pub const SUB_IOKIT_ACPI: u32 = err_sub(10);
pub const SUB_IOKIT_SMBUS: u32 = err_sub(11);
pub const SUB_IOKIT_AHCI: u32 = err_sub(12);
pub const SUB_IOKIT_POWERMANAGEMENT: u32 = err_sub(13);
pub const SUB_IOKIT_HIDSYS: u32 = err_sub(14);
pub const SUB_IOKIT_SCSI: u32 = err_sub(16);
pub const SUB_IOKIT_USBAUDIO: u32 = err_sub(17);
pub const SUB_IOKIT_WIRELESSCHARGING: u32 = err_sub(18);
pub const SUB_IOKIT_NVME: u32 = err_sub(28);
pub const SUB_IOKIT_THUNDERBOLT: u32 = err_sub(29);
pub const SUB_IOKIT_GRAPHICS_ACCELERATION: u32 = err_sub(30);
pub const SUB_IOKIT_KEYSTORE: u32 = err_sub(31);
pub const SUB_IOKIT_SMC: u32 = err_sub(32);
pub const SUB_IOKIT_APFS: u32 = err_sub(33);
pub const SUB_IOKIT_ACPIEC: u32 = err_sub(34);
pub const SUB_IOKIT_TIMESYNC_AVB: u32 = err_sub(35);
pub const SUB_IOKIT_PLATFORM: u32 = err_sub(0x2a);
pub const SUB_IOKIT_AUDIO_VIDEO: u32 = err_sub(0x45);
pub const SUB_IOKIT_CEC: u32 = err_sub(0x46);
pub const SUB_IOKIT_ARC: u32 = err_sub(0x47);
pub const SUB_IOKIT_BASEBAND: u32 = err_sub(0x80);
pub const SUB_IOKIT_HDA: u32 = err_sub(0xfe);
pub const SUB_IOKIT_HSIC: u32 = err_sub(0x147);
pub const SUB_IOKIT_SDIO: u32 = err_sub(0x174);
pub const SUB_IOKIT_WLAN: u32 = err_sub(0x208);
pub const SUB_IOKIT_APPLEEMBEDDEDSLEEPWAKEHANDLER: u32 = err_sub(0x209);
pub const SUB_IOKIT_APPLEPPM: u32 = err_sub(0x20a);
pub const SUB_IOKIT_VENDOR_SPECIFIC: u32 = err_sub(-2);
pub const SUB_IOKIT_RESERVED: u32 = err_sub(-1);

/// `iokit_common_err(code) = sys_iokit | sub_iokit_common | (code & 0x3fff)`.
#[inline]
pub const fn iokit_common_err(code: u32) -> i32 {
    (SYS_IOKIT | SUB_IOKIT_COMMON | (code & 0x3fff)) as i32
}

/// `iokit_family_err(sub, code) = sys_iokit | sub | (code & 0x3fff)`.
#[inline]
pub const fn iokit_family_err(sub: u32, code: u32) -> i32 {
    (SYS_IOKIT | sub | (code & 0x3fff)) as i32
}

/// `iokit_vendor_specific_err(code) = sys_iokit | sub_iokit_vendor_specific | (code & 0x3fff)`.
#[inline]
pub const fn iokit_vendor_specific_err(code: u32) -> i32 {
    (SYS_IOKIT | SUB_IOKIT_VENDOR_SPECIFIC | (code & 0x3fff)) as i32
}

pub const K_IORETURN_SUCCESS: i32 = 0;
pub const K_IORETURN_ERROR: i32 = iokit_common_err(0x2bc);
pub const K_IORETURN_NO_MEMORY: i32 = iokit_common_err(0x2bd);
pub const K_IORETURN_NO_RESOURCES: i32 = iokit_common_err(0x2be);
pub const K_IORETURN_IPC_ERROR: i32 = iokit_common_err(0x2bf);
pub const K_IORETURN_NO_DEVICE: i32 = iokit_common_err(0x2c0);
pub const K_IORETURN_NOT_PRIVILEGED: i32 = iokit_common_err(0x2c1);
pub const K_IORETURN_BAD_ARGUMENT: i32 = iokit_common_err(0x2c2);
pub const K_IORETURN_LOCKED_READ: i32 = iokit_common_err(0x2c3);
pub const K_IORETURN_LOCKED_WRITE: i32 = iokit_common_err(0x2c4);
pub const K_IORETURN_EXCLUSIVE_ACCESS: i32 = iokit_common_err(0x2c5);
pub const K_IORETURN_BAD_MESSAGE_ID: i32 = iokit_common_err(0x2c6);
pub const K_IORETURN_UNSUPPORTED: i32 = iokit_common_err(0x2c7);
pub const K_IORETURN_VM_ERROR: i32 = iokit_common_err(0x2c8);
pub const K_IORETURN_INTERNAL_ERROR: i32 = iokit_common_err(0x2c9);
pub const K_IORETURN_IO_ERROR: i32 = iokit_common_err(0x2ca);
pub const K_IORETURN_CANNOT_LOCK: i32 = iokit_common_err(0x2cc);
pub const K_IORETURN_NOT_OPEN: i32 = iokit_common_err(0x2cd);
pub const K_IORETURN_NOT_READABLE: i32 = iokit_common_err(0x2ce);
pub const K_IORETURN_NOT_WRITABLE: i32 = iokit_common_err(0x2cf);
pub const K_IORETURN_NOT_ALIGNED: i32 = iokit_common_err(0x2d0);
pub const K_IORETURN_BAD_MEDIA: i32 = iokit_common_err(0x2d1);
pub const K_IORETURN_STILL_OPEN: i32 = iokit_common_err(0x2d2);
pub const K_IORETURN_RLD_ERROR: i32 = iokit_common_err(0x2d3);
pub const K_IORETURN_DMA_ERROR: i32 = iokit_common_err(0x2d4);
pub const K_IORETURN_BUSY: i32 = iokit_common_err(0x2d5);
pub const K_IORETURN_TIMEOUT: i32 = iokit_common_err(0x2d6);
pub const K_IORETURN_OFFLINE: i32 = iokit_common_err(0x2d7);
pub const K_IORETURN_NOT_READY: i32 = iokit_common_err(0x2d8);
pub const K_IORETURN_NOT_ATTACHED: i32 = iokit_common_err(0x2d9);
pub const K_IORETURN_NO_CHANNELS: i32 = iokit_common_err(0x2da);
pub const K_IORETURN_NO_SPACE: i32 = iokit_common_err(0x2db);
pub const K_IORETURN_PORT_EXISTS: i32 = iokit_common_err(0x2dd);
pub const K_IORETURN_CANNOT_WIRE: i32 = iokit_common_err(0x2de);
pub const K_IORETURN_NO_INTERRUPT: i32 = iokit_common_err(0x2df);
pub const K_IORETURN_NO_FRAMES: i32 = iokit_common_err(0x2e0);
pub const K_IORETURN_MESSAGE_TOO_LARGE: i32 = iokit_common_err(0x2e1);
pub const K_IORETURN_NOT_PERMITTED: i32 = iokit_common_err(0x2e2);
pub const K_IORETURN_NO_POWER: i32 = iokit_common_err(0x2e3);
pub const K_IORETURN_NO_MEDIA: i32 = iokit_common_err(0x2e4);
pub const K_IORETURN_UNFORMATTED_MEDIA: i32 = iokit_common_err(0x2e5);
pub const K_IORETURN_UNSUPPORTED_MODE: i32 = iokit_common_err(0x2e6);
pub const K_IORETURN_UNDERRUN: i32 = iokit_common_err(0x2e7);
pub const K_IORETURN_OVERRUN: i32 = iokit_common_err(0x2e8);
pub const K_IORETURN_DEVICE_ERROR: i32 = iokit_common_err(0x2e9);
pub const K_IORETURN_NO_COMPLETION: i32 = iokit_common_err(0x2ea);
pub const K_IORETURN_ABORTED: i32 = iokit_common_err(0x2eb);
pub const K_IORETURN_NO_BANDWIDTH: i32 = iokit_common_err(0x2ec);
pub const K_IORETURN_NOT_RESPONDING: i32 = iokit_common_err(0x2ed);
pub const K_IORETURN_ISO_TOO_OLD: i32 = iokit_common_err(0x2ee);
pub const K_IORETURN_ISO_TOO_NEW: i32 = iokit_common_err(0x2ef);
pub const K_IORETURN_NOT_FOUND: i32 = iokit_common_err(0x2f0);
pub const K_IORETURN_INVALID: i32 = iokit_common_err(0x1);

/// Returns the canonical Darwin `IOReturn` symbol name for `code`.
pub const fn ioreturn_name(code: i32) -> &'static str {
    match code {
        K_IORETURN_SUCCESS => "kIOReturnSuccess",
        K_IORETURN_ERROR => "kIOReturnError",
        K_IORETURN_NO_MEMORY => "kIOReturnNoMemory",
        K_IORETURN_NO_RESOURCES => "kIOReturnNoResources",
        K_IORETURN_IPC_ERROR => "kIOReturnIPCError",
        K_IORETURN_NO_DEVICE => "kIOReturnNoDevice",
        K_IORETURN_NOT_PRIVILEGED => "kIOReturnNotPrivileged",
        K_IORETURN_BAD_ARGUMENT => "kIOReturnBadArgument",
        K_IORETURN_LOCKED_READ => "kIOReturnLockedRead",
        K_IORETURN_LOCKED_WRITE => "kIOReturnLockedWrite",
        K_IORETURN_EXCLUSIVE_ACCESS => "kIOReturnExclusiveAccess",
        K_IORETURN_BAD_MESSAGE_ID => "kIOReturnBadMessageID",
        K_IORETURN_UNSUPPORTED => "kIOReturnUnsupported",
        K_IORETURN_VM_ERROR => "kIOReturnVMError",
        K_IORETURN_INTERNAL_ERROR => "kIOReturnInternalError",
        K_IORETURN_IO_ERROR => "kIOReturnIOError",
        K_IORETURN_CANNOT_LOCK => "kIOReturnCannotLock",
        K_IORETURN_NOT_OPEN => "kIOReturnNotOpen",
        K_IORETURN_NOT_READABLE => "kIOReturnNotReadable",
        K_IORETURN_NOT_WRITABLE => "kIOReturnNotWritable",
        K_IORETURN_NOT_ALIGNED => "kIOReturnNotAligned",
        K_IORETURN_BAD_MEDIA => "kIOReturnBadMedia",
        K_IORETURN_STILL_OPEN => "kIOReturnStillOpen",
        K_IORETURN_RLD_ERROR => "kIOReturnRLDError",
        K_IORETURN_DMA_ERROR => "kIOReturnDMAError",
        K_IORETURN_BUSY => "kIOReturnBusy",
        K_IORETURN_TIMEOUT => "kIOReturnTimeout",
        K_IORETURN_OFFLINE => "kIOReturnOffline",
        K_IORETURN_NOT_READY => "kIOReturnNotReady",
        K_IORETURN_NOT_ATTACHED => "kIOReturnNotAttached",
        K_IORETURN_NO_CHANNELS => "kIOReturnNoChannels",
        K_IORETURN_NO_SPACE => "kIOReturnNoSpace",
        K_IORETURN_PORT_EXISTS => "kIOReturnPortExists",
        K_IORETURN_CANNOT_WIRE => "kIOReturnCannotWire",
        K_IORETURN_NO_INTERRUPT => "kIOReturnNoInterrupt",
        K_IORETURN_NO_FRAMES => "kIOReturnNoFrames",
        K_IORETURN_MESSAGE_TOO_LARGE => "kIOReturnMessageTooLarge",
        K_IORETURN_NOT_PERMITTED => "kIOReturnNotPermitted",
        K_IORETURN_NO_POWER => "kIOReturnNoPower",
        K_IORETURN_NO_MEDIA => "kIOReturnNoMedia",
        K_IORETURN_UNFORMATTED_MEDIA => "kIOReturnUnformattedMedia",
        K_IORETURN_UNSUPPORTED_MODE => "kIOReturnUnsupportedMode",
        K_IORETURN_UNDERRUN => "kIOReturnUnderrun",
        K_IORETURN_OVERRUN => "kIOReturnOverrun",
        K_IORETURN_DEVICE_ERROR => "kIOReturnDeviceError",
        K_IORETURN_NO_COMPLETION => "kIOReturnNoCompletion",
        K_IORETURN_ABORTED => "kIOReturnAborted",
        K_IORETURN_NO_BANDWIDTH => "kIOReturnNoBandwidth",
        K_IORETURN_NOT_RESPONDING => "kIOReturnNotResponding",
        K_IORETURN_ISO_TOO_OLD => "kIOReturnIsoTooOld",
        K_IORETURN_ISO_TOO_NEW => "kIOReturnIsoTooNew",
        K_IORETURN_NOT_FOUND => "kIOReturnNotFound",
        K_IORETURN_INVALID => "kIOReturnInvalid",
        _ => "kIOReturnUnknown",
    }
}


#[path = "consts_mach_defs.rs"]
mod consts_mach_defs;
pub use consts_mach_defs::*;

#[path = "consts_host_voucher_defs.rs"]
mod consts_host_voucher_defs;
pub use consts_host_voucher_defs::*;

/// Returns the Darwin MIG subsystem name for a given `msgh_id`.
pub const fn mig_subsystem_name(msgh_id: i32) -> &'static str {
    match msgh_id {
        64..=127 => "notify",
        200..=299 => "mach_host",
        2400..=2499 => "exc",
        400..=499 => "host_priv",
        1000..=1099 => "clock",
        1200..=1299 => "clock_priv",
        2800..=2899 => "iokit",
        3000..=3099 => "processor",
        3200..=3299 => "mach_port",
        3400..=3499 => "task",
        3600..=3699 => "thread_act",
        3800..=3899 => "vm_map",
        4000..=4099 => "processor_set",
        4800..=4899 => "mach_vm",
        5400..=5499 => "mach_voucher",
        5600..=5699 => "mach_voucher_attr_control",
        47200..=47299 => "dirhelper",
        716200..=716299 => "mach_eventlink",
        3125107 => "clock_reply",
        _ => "unknown",
    }
}

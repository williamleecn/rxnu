//! Darwin 25 (`xnu-12377.121.6`) host, clock, processor, voucher, and eventlink MIG `.defs` IDs.
//!
//! All IDs are skip-counted directly via `gcc -E -P -D__LP64__=1 -DKERNEL_SERVER=1` against authentic
//! `xnu-12377.121.6/osfmk/mach/` definitions:
//! - `mach_host.defs` (subsystem `200`, `KERNEL_SERVER=1`)
//! - `host_priv.defs` (subsystem `400`, `KERNEL_SERVER=1`)
//! - `clock.defs` (subsystem `1000`, `KERNEL_SERVER=1`)
//! - `clock_priv.defs` (subsystem `1200`, `KERNEL_SERVER=1`)
//! - `processor.defs` (subsystem `3000`, `KERNEL_SERVER=1`)
//! - `processor_set.defs` (subsystem `4000`, `KERNEL_SERVER=1`)
//! - `mach_voucher.defs` (subsystem `5400`, `KERNEL_SERVER=1`)
//! - `mach_voucher_attr_control.defs` (subsystem `5600`, `KERNEL_SERVER=1`)
//! - `mach_eventlink.defs` (subsystem `716200`, `KERNEL_SERVER=1`)
//! - `clock_reply.defs` (subsystem `3125107`, `simpleroutine`)
//!
//! Existing public constants in `consts.rs` remain unchanged for backwards compatibility.
//! Where a legacy constant in `consts.rs` differs from or shares a name with the `-DKERNEL_SERVER=1`
//! skip-counted `.defs` number, the authentic `.defs` constant carries an `_XNU25` suffix.

// ---------------------------------------------------------------------------
// mach_host.defs (subsystem 200, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_HOST_BASE: i32 = 200;
pub const MIG_HOST_INFO_XNU25: i32 = 200;
pub const MIG_HOST_KERNEL_VERSION_XNU25: i32 = 201;
pub const MIG_HOST_PAGE_SIZE_XNU25: i32 = 202;
pub const MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY: i32 = 203;
pub const MIG_HOST_PROCESSOR_INFO_XNU25: i32 = 204;
pub const MIG_HOST_GET_IO_MAIN_XNU25: i32 = 205;
pub const MIG_HOST_GET_CLOCK_SERVICE_XNU25: i32 = 206;
pub const MIG_KMOD_GET_INFO: i32 = 207;
// 208: skip;
pub const MIG_HOST_VIRTUAL_PHYSICAL_TABLE_INFO: i32 = 209;
// 210..=212: 3 skip; directives
pub const MIG_PROCESSOR_SET_DEFAULT_XNU25: i32 = 213;
// 214: skip;
pub const MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY_64: i32 = 215;
pub const MIG_HOST_STATISTICS_FROM_USER: i32 = 216;
pub const MIG_HOST_REQUEST_NOTIFICATION_XNU25: i32 = 217;
pub const MIG_HOST_LOCKGROUP_INFO: i32 = 218;
pub const MIG_HOST_STATISTICS64_FROM_USER: i32 = 219;
pub const MIG_MACH_ZONE_INFO: i32 = 220;
// 221: skip;
pub const MIG_KERNELRPC_HOST_CREATE_MACH_VOUCHER: i32 = 222;
// 223..=224: 2 skip; directives
pub const MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG_XNU25: i32 = 225;
// 226: skip;
pub const MIG_MACH_MEMORY_INFO_XNU25: i32 = 227;
pub const MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS: i32 = 228;
// 229..=230: 2 skip; directives
pub const MIG_MACH_ZONE_INFO_FOR_ZONE: i32 = 231;
// 232..=234: 3 skip; directives
pub const MIG_MACH_MEMORY_INFO_REDACTED: i32 = 235;

// ---------------------------------------------------------------------------
// host_priv.defs (subsystem 400, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_HOST_PRIV_BASE: i32 = 400;
pub const MIG_HOST_GET_BOOT_INFO_XNU25: i32 = 400;
pub const MIG_HOST_REBOOT_XNU25: i32 = 401;
pub const MIG_HOST_PRIV_STATISTICS: i32 = 402;
pub const MIG_HOST_DEFAULT_MEMORY_MANAGER: i32 = 403;
pub const MIG_VM_WIRE: i32 = 404;
pub const MIG_THREAD_WIRE: i32 = 405;
// 406: skip;
pub const MIG_HOST_PROCESSORS_XNU25: i32 = 407;
// 408..=411: 4 skip; directives (legacy MIG_HOST_GET_CLOCK_CONTROL = 408)
pub const MIG_HOST_GET_SPECIAL_PORT_XNU25: i32 = 412;
pub const MIG_HOST_SET_SPECIAL_PORT: i32 = 413;
pub const MIG_HOST_SET_EXCEPTION_PORTS: i32 = 414;
pub const MIG_HOST_GET_EXCEPTION_PORTS: i32 = 415;
pub const MIG_HOST_SWAP_EXCEPTION_PORTS: i32 = 416;
// 417: skip;
pub const MIG_MACH_VM_WIRE_EXTERNAL_XNU25: i32 = 418;
pub const MIG_HOST_PROCESSOR_SETS_XNU25: i32 = 419;
pub const MIG_HOST_PROCESSOR_SET_PRIV_XNU25: i32 = 420;
// 421..=422: 2 skip; directives
pub const MIG_HOST_SET_UND_SERVER: i32 = 423;
pub const MIG_HOST_GET_UND_SERVER: i32 = 424;
pub const MIG_KEXT_REQUEST: i32 = 425;

// ---------------------------------------------------------------------------
// clock.defs (subsystem 1000, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_CLOCK_BASE: i32 = 1000;
pub const MIG_CLOCK_GET_TIME_XNU25: i32 = 1000;
pub const MIG_CLOCK_GET_ATTRIBUTES_XNU25: i32 = 1001;
pub const MIG_CLOCK_ALARM: i32 = 1002;

// ---------------------------------------------------------------------------
// clock_priv.defs (subsystem 1200, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_CLOCK_PRIV_BASE: i32 = 1200;
pub const MIG_CLOCK_SET_TIME: i32 = 1200;
pub const MIG_CLOCK_SET_ATTRIBUTES: i32 = 1201;

// ---------------------------------------------------------------------------
// processor.defs (subsystem 3000, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_PROCESSOR_BASE: i32 = 3000;
pub const MIG_PROCESSOR_START_FROM_USER: i32 = 3000;
pub const MIG_PROCESSOR_EXIT_FROM_USER: i32 = 3001;
pub const MIG_PROCESSOR_INFO: i32 = 3002;
pub const MIG_PROCESSOR_CONTROL: i32 = 3003;
pub const MIG_PROCESSOR_ASSIGN: i32 = 3004;
pub const MIG_PROCESSOR_GET_ASSIGNMENT: i32 = 3005;

// ---------------------------------------------------------------------------
// processor_set.defs (subsystem 4000, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_PROCESSOR_SET_BASE: i32 = 4000;
pub const MIG_PROCESSOR_SET_STATISTICS_XNU25: i32 = 4000;
// 4001..=4004: 4 skip; directives
pub const MIG_PROCESSOR_SET_TASKS_XNU25: i32 = 4005;
// 4006..=4008: 3 skip; directives (legacy MIG_PROCESSOR_SET_THREADS = 4006)
pub const MIG_PROCESSOR_SET_INFO_XNU25: i32 = 4009;
pub const MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR_XNU25: i32 = 4010;

// ---------------------------------------------------------------------------
// mach_voucher.defs (subsystem 5400, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_VOUCHER_BASE: i32 = 5400;
pub const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT_XNU25: i32 = 5400;
pub const MIG_KERNELRPC_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: i32 = 5401;
pub const MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES_XNU25: i32 = 5402;
pub const MIG_MACH_VOUCHER_ATTR_COMMAND_XNU25: i32 = 5403;
pub const MIG_MACH_VOUCHER_DEBUG_INFO_XNU25: i32 = 5404;

// ---------------------------------------------------------------------------
// mach_voucher_attr_control.defs (subsystem 5600, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_VOUCHER_ATTR_CONTROL_BASE: i32 = 5600;
// 5600..=5601: 2 skip; directives under KERNEL_SERVER
// (was mach_voucher_attr_control_get_values, mach_voucher_attr_control_create_mach_voucher)

// ---------------------------------------------------------------------------
// mach_eventlink.defs (subsystem 716200, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_EVENTLINK_BASE: i32 = 716200;
pub const MIG_MACH_EVENTLINK_CREATE: i32 = 716200;
pub const MIG_MACH_EVENTLINK_DESTROY: i32 = 716201;
pub const MIG_MACH_EVENTLINK_ASSOCIATE: i32 = 716202;
pub const MIG_MACH_EVENTLINK_DISASSOCIATE: i32 = 716203;

// ---------------------------------------------------------------------------
// clock_reply.defs (subsystem 3125107, simpleroutine)
// ---------------------------------------------------------------------------

pub const MIG_CLOCK_REPLY_BASE: i32 = 3125107;
pub const MIG_CLOCK_ALARM_REPLY: i32 = 3125107;

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Maps a Darwin 25 host/clock/processor/voucher/eventlink MIG routine ID
/// (`mach_host`, `host_priv`, `clock`, `clock_priv`, `clock_reply`, `processor`,
/// `processor_set`, `mach_voucher`, `mach_voucher_attr_control`, `mach_eventlink`)
/// to its canonical `.defs` routine name.
pub fn mig_host_voucher_routine_name(id: i32) -> Option<&'static str> {
    let name = match id {
        // mach_host.defs (200)
        MIG_HOST_INFO_XNU25 => "host_info",
        MIG_HOST_KERNEL_VERSION_XNU25 => "host_kernel_version",
        MIG_HOST_PAGE_SIZE_XNU25 => "_host_page_size",
        MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY => "mach_memory_object_memory_entry",
        MIG_HOST_PROCESSOR_INFO_XNU25 => "host_processor_info",
        MIG_HOST_GET_IO_MAIN_XNU25 => "host_get_io_main",
        MIG_HOST_GET_CLOCK_SERVICE_XNU25 => "host_get_clock_service",
        MIG_KMOD_GET_INFO => "kmod_get_info",
        MIG_HOST_VIRTUAL_PHYSICAL_TABLE_INFO => "host_virtual_physical_table_info",
        MIG_PROCESSOR_SET_DEFAULT_XNU25 => "processor_set_default",
        MIG_MACH_MEMORY_OBJECT_MEMORY_ENTRY_64 => "mach_memory_object_memory_entry_64",
        MIG_HOST_STATISTICS_FROM_USER => "host_statistics_from_user",
        MIG_HOST_REQUEST_NOTIFICATION_XNU25 => "host_request_notification",
        MIG_HOST_LOCKGROUP_INFO => "host_lockgroup_info",
        MIG_HOST_STATISTICS64_FROM_USER => "host_statistics64_from_user",
        MIG_MACH_ZONE_INFO => "mach_zone_info",
        MIG_KERNELRPC_HOST_CREATE_MACH_VOUCHER => "_kernelrpc_host_create_mach_voucher",
        MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG_XNU25 => "host_set_atm_diagnostic_flag",
        MIG_MACH_MEMORY_INFO_XNU25 => "mach_memory_info",
        MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS => "host_set_multiuser_config_flags",
        MIG_MACH_ZONE_INFO_FOR_ZONE => "mach_zone_info_for_zone",
        MIG_MACH_MEMORY_INFO_REDACTED => "mach_memory_info_redacted",
        // host_priv.defs (400)
        MIG_HOST_GET_BOOT_INFO_XNU25 => "host_get_boot_info",
        MIG_HOST_REBOOT_XNU25 => "host_reboot",
        MIG_HOST_PRIV_STATISTICS => "host_priv_statistics",
        MIG_HOST_DEFAULT_MEMORY_MANAGER => "host_default_memory_manager",
        MIG_VM_WIRE => "vm_wire",
        MIG_THREAD_WIRE => "thread_wire",
        MIG_HOST_PROCESSORS_XNU25 => "host_processors",
        MIG_HOST_GET_SPECIAL_PORT_XNU25 => "host_get_special_port",
        MIG_HOST_SET_SPECIAL_PORT => "host_set_special_port",
        MIG_HOST_SET_EXCEPTION_PORTS => "host_set_exception_ports",
        MIG_HOST_GET_EXCEPTION_PORTS => "host_get_exception_ports",
        MIG_HOST_SWAP_EXCEPTION_PORTS => "host_swap_exception_ports",
        MIG_MACH_VM_WIRE_EXTERNAL_XNU25 => "mach_vm_wire_external",
        MIG_HOST_PROCESSOR_SETS_XNU25 => "host_processor_sets",
        MIG_HOST_PROCESSOR_SET_PRIV_XNU25 => "host_processor_set_priv",
        MIG_HOST_SET_UND_SERVER => "host_set_UNDServer",
        MIG_HOST_GET_UND_SERVER => "host_get_UNDServer",
        MIG_KEXT_REQUEST => "kext_request",
        // clock.defs (1000) & clock_priv.defs (1200)
        MIG_CLOCK_GET_TIME_XNU25 => "clock_get_time",
        MIG_CLOCK_GET_ATTRIBUTES_XNU25 => "clock_get_attributes",
        MIG_CLOCK_ALARM => "clock_alarm",
        MIG_CLOCK_SET_TIME => "clock_set_time",
        MIG_CLOCK_SET_ATTRIBUTES => "clock_set_attributes",
        // processor.defs (3000)
        MIG_PROCESSOR_START_FROM_USER => "processor_start_from_user",
        MIG_PROCESSOR_EXIT_FROM_USER => "processor_exit_from_user",
        MIG_PROCESSOR_INFO => "processor_info",
        MIG_PROCESSOR_CONTROL => "processor_control",
        MIG_PROCESSOR_ASSIGN => "processor_assign",
        MIG_PROCESSOR_GET_ASSIGNMENT => "processor_get_assignment",
        // processor_set.defs (4000)
        MIG_PROCESSOR_SET_STATISTICS_XNU25 => "processor_set_statistics",
        MIG_PROCESSOR_SET_TASKS_XNU25 => "processor_set_tasks",
        MIG_PROCESSOR_SET_INFO_XNU25 => "processor_set_info",
        MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR_XNU25 => "processor_set_tasks_with_flavor",
        // mach_voucher.defs (5400)
        MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT_XNU25 => "mach_voucher_extract_attr_content",
        MIG_KERNELRPC_MACH_VOUCHER_EXTRACT_ATTR_RECIPE => {
            "_kernelrpc_mach_voucher_extract_attr_recipe"
        }
        MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES_XNU25 => "mach_voucher_extract_all_attr_recipes",
        MIG_MACH_VOUCHER_ATTR_COMMAND_XNU25 => "mach_voucher_attr_command",
        MIG_MACH_VOUCHER_DEBUG_INFO_XNU25 => "mach_voucher_debug_info",
        // mach_eventlink.defs (716200)
        MIG_MACH_EVENTLINK_CREATE => "mach_eventlink_create",
        MIG_MACH_EVENTLINK_DESTROY => "mach_eventlink_destroy",
        MIG_MACH_EVENTLINK_ASSOCIATE => "mach_eventlink_associate",
        MIG_MACH_EVENTLINK_DISASSOCIATE => "mach_eventlink_disassociate",
        // clock_reply.defs (3125107)
        MIG_CLOCK_ALARM_REPLY => "clock_alarm_reply",
        _ => return None,
    };
    Some(name)
}

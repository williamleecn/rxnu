//! Darwin 25 (`xnu-12377.121.6`) core MIG `.defs` routine IDs and helpers.
//!
//! All IDs are skip-counted directly via `gcc -E -P -D__LP64__=1` against authentic
//! `xnu-12377.121.6/osfmk/mach/` definitions:
//! - `notify.defs` + `notify.h` (subsystem `64`, `KERNEL_USER=1`)
//! - `exc.defs` (subsystem `2401`, `KERNEL_USER=1`)
//! - `mach_exc.defs` (subsystem `2405`, `KERNEL_USER=1`)
//! - `mach_port.defs` (subsystem `3200`, `KERNEL_SERVER=1`)
//! - `task.defs` (subsystem `3400`, `KERNEL_SERVER=1`)
//! - `thread_act.defs` (subsystem `3600`, `KERNEL_SERVER=1`)
//! - `vm_map.defs` (subsystem `3800`, `KERNEL_SERVER=1`)
//! - `mach_vm.defs` (subsystem `4800`, `KERNEL_SERVER=1`)
//!
//! Existing public constants in `consts.rs` remain unchanged for backwards compatibility.
//! Where a legacy Wave 20 constant in `consts.rs` differs from the `-DKERNEL_SERVER=1`
//! skip-counted `.defs` number, the authentic `.defs` constant carries an `_XNU25` suffix.

// ---------------------------------------------------------------------------
// notify.defs / notify.h (subsystem 64, KERNEL_USER)
// ---------------------------------------------------------------------------

pub const MACH_NOTIFY_FIRST: i32 = 64;
pub const MACH_NOTIFY_PORT_DELETED: i32 = 65;
pub const MACH_NOTIFY_SEND_POSSIBLE: i32 = 66;
// 67, 68: skip;
pub const MACH_NOTIFY_PORT_DESTROYED: i32 = 69;
pub const MACH_NOTIFY_NO_SENDERS: i32 = 70;
pub const MACH_NOTIFY_SEND_ONCE: i32 = 71;
pub const MACH_NOTIFY_DEAD_NAME: i32 = 72;
pub const MACH_NOTIFY_LAST: i32 = 77;

// ---------------------------------------------------------------------------
// exc.defs (subsystem 2401, KERNEL_USER)
// ---------------------------------------------------------------------------

pub const MIG_EXC_BASE: i32 = 2401;
pub const MIG_EXCEPTION_RAISE: i32 = 2401;
pub const MIG_EXCEPTION_RAISE_STATE: i32 = 2402;
pub const MIG_EXCEPTION_RAISE_STATE_IDENTITY: i32 = 2403;

// ---------------------------------------------------------------------------
// mach_exc.defs (subsystem 2405, KERNEL_USER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_EXC_BASE: i32 = 2405;
pub const MIG_MACH_EXCEPTION_RAISE: i32 = 2405;
pub const MIG_MACH_EXCEPTION_RAISE_STATE: i32 = 2406;
pub const MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY: i32 = 2407;
pub const MIG_MACH_EXCEPTION_RAISE_IDENTITY_PROTECTED: i32 = 2408;
pub const MIG_MACH_EXCEPTION_RAISE_BACKTRACE: i32 = 2409;
pub const MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED: i32 = 2410;

// ---------------------------------------------------------------------------
// mach_port.defs (subsystem 3200, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_PORT_BASE: i32 = 3200;
pub const MIG_MACH_PORT_NAMES_XNU25: i32 = 3200;
pub const MIG_MACH_PORT_TYPE_XNU25: i32 = 3201;
// 3202: skip; (mach_port_rename excluded under KERNEL_SERVER)
pub const MIG_MACH_PORT_ALLOCATE_NAME_XNU25: i32 = 3203;
pub const MIG_MACH_PORT_ALLOCATE_XNU25: i32 = 3204;
pub const MIG_MACH_PORT_DESTROY_XNU25: i32 = 3205;
pub const MIG_MACH_PORT_DEALLOCATE_XNU25: i32 = 3206;
pub const MIG_MACH_PORT_GET_REFS_XNU25: i32 = 3207;
pub const MIG_MACH_PORT_MOD_REFS_XNU25: i32 = 3208;
pub const MIG_MACH_PORT_PEEK_XNU25: i32 = 3209;
pub const MIG_MACH_PORT_SET_MSCOUNT_XNU25: i32 = 3210;
pub const MIG_MACH_PORT_GET_SET_STATUS: i32 = 3211;
pub const MIG_MACH_PORT_MOVE_MEMBER: i32 = 3212;
pub const MIG_MACH_PORT_REQUEST_NOTIFICATION_XNU25: i32 = 3213;
pub const MIG_MACH_PORT_INSERT_RIGHT_XNU25: i32 = 3214;
pub const MIG_MACH_PORT_EXTRACT_RIGHT_XNU25: i32 = 3215;
pub const MIG_MACH_PORT_SET_SEQNO_XNU25: i32 = 3216;
pub const MIG_MACH_PORT_GET_ATTRIBUTES_XNU25: i32 = 3217;
pub const MIG_MACH_PORT_SET_ATTRIBUTES_XNU25: i32 = 3218;
pub const MIG_MACH_PORT_ALLOCATE_QOS: i32 = 3219;
pub const MIG_MACH_PORT_ALLOCATE_FULL: i32 = 3220;
pub const MIG_TASK_SET_PORT_SPACE: i32 = 3221;
pub const MIG_MACH_PORT_GET_SRIGHTS: i32 = 3222;
pub const MIG_MACH_PORT_SPACE_INFO: i32 = 3223;
pub const MIG_MACH_PORT_DNREQUEST_INFO: i32 = 3224;
// 3225: skip;
pub const MIG_MACH_PORT_INSERT_MEMBER_XNU25: i32 = 3226;
pub const MIG_MACH_PORT_EXTRACT_MEMBER_XNU25: i32 = 3227;
pub const MIG_MACH_PORT_GET_CONTEXT_XNU25: i32 = 3228;
pub const MIG_MACH_PORT_SET_CONTEXT: i32 = 3229;
pub const MIG_MACH_PORT_KOBJECT: i32 = 3230;
pub const MIG_MACH_PORT_CONSTRUCT_XNU25: i32 = 3231;
pub const MIG_MACH_PORT_DESTRUCT_XNU25: i32 = 3232;
pub const MIG_MACH_PORT_GUARD_XNU25: i32 = 3233;
pub const MIG_MACH_PORT_UNGUARD_XNU25: i32 = 3234;
pub const MIG_MACH_PORT_SPACE_BASIC_INFO: i32 = 3235;
pub const MIG_MACH_PORT_SPECIAL_REPLY_PORT_RESET_LINK: i32 = 3236;
pub const MIG_MACH_PORT_GUARD_WITH_FLAGS: i32 = 3237;
pub const MIG_MACH_PORT_SWAP_GUARD: i32 = 3238;
pub const MIG_MACH_PORT_KOBJECT_DESCRIPTION: i32 = 3239;
pub const MIG_MACH_PORT_IS_CONNECTION_FOR_SERVICE: i32 = 3240;
pub const MIG_MACH_PORT_GET_SERVICE_PORT_INFO: i32 = 3241;
pub const MIG_MACH_PORT_ASSERT_ATTRIBUTES: i32 = 3242;

// ---------------------------------------------------------------------------
// task.defs (subsystem 3400, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_TASK_BASE: i32 = 3400;
// 3400: skip; (task_create excluded under KERNEL_SERVER)
pub const MIG_TASK_CREATE_XNU25: i32 = 3400;
pub const MIG_TASK_TERMINATE_XNU25: i32 = 3401;
pub const MIG_TASK_THREADS_XNU25: i32 = 3402;
pub const MIG_MACH_PORTS_REGISTER3: i32 = 3403;
pub const MIG_MACH_PORTS_LOOKUP3: i32 = 3404;
pub const MIG_TASK_INFO_XNU25: i32 = 3405;
pub const MIG_TASK_SET_INFO_XNU25: i32 = 3406;
pub const MIG_TASK_SUSPEND_XNU25: i32 = 3407;
pub const MIG_TASK_RESUME_XNU25: i32 = 3408;
pub const MIG_TASK_GET_SPECIAL_PORT_XNU25: i32 = 3409;
pub const MIG_TASK_SET_SPECIAL_PORT_XNU25: i32 = 3410;
pub const MIG_THREAD_CREATE_XNU25: i32 = 3411;
pub const MIG_THREAD_CREATE_RUNNING_XNU25: i32 = 3412;
pub const MIG_TASK_SET_EXCEPTION_PORTS_XNU25: i32 = 3413;
pub const MIG_TASK_GET_EXCEPTION_PORTS_XNU25: i32 = 3414;
pub const MIG_TASK_SWAP_EXCEPTION_PORTS_XNU25: i32 = 3415;
// 3416..=3417: skip; (lock_set_create, lock_set_destroy)
pub const MIG_SEMAPHORE_CREATE_XNU25: i32 = 3418;
pub const MIG_SEMAPHORE_DESTROY_XNU25: i32 = 3419;
pub const MIG_TASK_POLICY_SET_XNU25: i32 = 3420;
pub const MIG_TASK_POLICY_GET_XNU25: i32 = 3421;
// 3422..=3432: 11 skip; directives under KERNEL_SERVER
pub const MIG_TASK_GET_STATE: i32 = 3433;
pub const MIG_TASK_SET_STATE: i32 = 3434;
pub const MIG_TASK_SET_PHYS_FOOTPRINT_LIMIT: i32 = 3435;
pub const MIG_TASK_SUSPEND2: i32 = 3436;
pub const MIG_TASK_RESUME2: i32 = 3437;
pub const MIG_TASK_PURGABLE_INFO: i32 = 3438;
pub const MIG_TASK_GET_MACH_VOUCHER_XNU25: i32 = 3439;
pub const MIG_TASK_SET_MACH_VOUCHER_XNU25: i32 = 3440;
pub const MIG_TASK_SWAP_MACH_VOUCHER_XNU25: i32 = 3441;
pub const MIG_TASK_GENERATE_CORPSE: i32 = 3442;
pub const MIG_TASK_MAP_CORPSE_INFO: i32 = 3443;
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS_XNU25: i32 = 3444;
pub const MIG_TASK_UNREGISTER_DYLD_IMAGE_INFOS: i32 = 3445;
pub const MIG_TASK_GET_DYLD_IMAGE_INFOS: i32 = 3446;
pub const MIG_TASK_REGISTER_DYLD_SHARED_CACHE_IMAGE_INFO: i32 = 3447;
pub const MIG_TASK_REGISTER_DYLD_SET_DYLD_STATE: i32 = 3448;
pub const MIG_TASK_REGISTER_DYLD_GET_PROCESS_STATE: i32 = 3449;
pub const MIG_TASK_MAP_CORPSE_INFO_64: i32 = 3450;
pub const MIG_TASK_INSPECT_XNU25: i32 = 3451;
pub const MIG_TASK_GET_EXC_GUARD_BEHAVIOR: i32 = 3452;
pub const MIG_TASK_SET_EXC_GUARD_BEHAVIOR: i32 = 3453;
// 3454: skip;
pub const MIG_TASK_IS_SELF_XNU25: i32 = 3455;
pub const MIG_TASK_DYLD_PROCESS_INFO_NOTIFY_REGISTER: i32 = 3456;
pub const MIG_TASK_CREATE_IDENTITY_TOKEN: i32 = 3457;
pub const MIG_TASK_IDENTITY_TOKEN_GET_TASK_PORT: i32 = 3458;
pub const MIG_TASK_DYLD_PROCESS_INFO_NOTIFY_DEREGISTER: i32 = 3459;
pub const MIG_TASK_GET_EXCEPTION_PORTS_INFO: i32 = 3460;
pub const MIG_TASK_TEST_SYNC_UPCALL: i32 = 3461;
pub const MIG_TASK_SET_CORPSE_FORKING_BEHAVIOR: i32 = 3462;
pub const MIG_TASK_TEST_ASYNC_UPCALL_PROPAGATION: i32 = 3463;
pub const MIG_TASK_MAP_KCDATA_OBJECT_64: i32 = 3464;
pub const MIG_TASK_REGISTER_HARDENED_EXCEPTION_HANDLER: i32 = 3465;

// ---------------------------------------------------------------------------
// thread_act.defs (subsystem 3600, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_THREAD_ACT_BASE: i32 = 3600;
pub const MIG_THREAD_TERMINATE_XNU25: i32 = 3600;
pub const MIG_ACT_GET_STATE: i32 = 3601;
pub const MIG_ACT_SET_STATE: i32 = 3602;
pub const MIG_THREAD_GET_STATE_XNU25: i32 = 3603;
pub const MIG_THREAD_SET_STATE_XNU25: i32 = 3604;
pub const MIG_THREAD_SUSPEND_XNU25: i32 = 3605;
pub const MIG_THREAD_RESUME_XNU25: i32 = 3606;
pub const MIG_THREAD_ABORT_XNU25: i32 = 3607;
pub const MIG_THREAD_ABORT_SAFELY_XNU25: i32 = 3608;
pub const MIG_THREAD_DEPRESS_ABORT: i32 = 3609;
pub const MIG_THREAD_GET_SPECIAL_PORT_XNU25: i32 = 3610;
pub const MIG_THREAD_SET_SPECIAL_PORT_XNU25: i32 = 3611;
pub const MIG_THREAD_INFO_XNU25: i32 = 3612;
pub const MIG_THREAD_SET_EXCEPTION_PORTS: i32 = 3613;
pub const MIG_THREAD_GET_EXCEPTION_PORTS: i32 = 3614;
pub const MIG_THREAD_SWAP_EXCEPTION_PORTS: i32 = 3615;
pub const MIG_THREAD_POLICY_XNU25: i32 = 3616;
pub const MIG_THREAD_POLICY_SET_XNU25: i32 = 3617;
pub const MIG_THREAD_POLICY_GET_XNU25: i32 = 3618;
// 3619..=3623: 5 skip; directives under KERNEL_SERVER
pub const MIG_THREAD_SET_POLICY_XNU25: i32 = 3624;
pub const MIG_THREAD_GET_MACH_VOUCHER_XNU25: i32 = 3625;
pub const MIG_THREAD_SET_MACH_VOUCHER_XNU25: i32 = 3626;
pub const MIG_THREAD_SWAP_MACH_VOUCHER_XNU25: i32 = 3627;
pub const MIG_THREAD_CONVERT_THREAD_STATE_XNU25: i32 = 3628;
// 3629: skip; (thread_raise_exception under CONFIG_ROSETTA)
pub const MIG_THREAD_GET_EXCEPTION_PORTS_INFO: i32 = 3630;
pub const MIG_THREAD_ADOPT_EXCEPTION_HANDLER: i32 = 3631;
pub const MIG_THREAD_SUSPEND2: i32 = 3632;
pub const MIG_THREAD_RESUME2: i32 = 3633;

// ---------------------------------------------------------------------------
// vm_map.defs (subsystem 3800, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_VM_MAP_BASE: i32 = 3800;
pub const MIG_VM_REGION_XNU25: i32 = 3800;
// 3801..=3803: 3 skip; directives under KERNEL_SERVER
pub const MIG_VM_INHERIT_XNU25: i32 = 3804;
pub const MIG_VM_READ_XNU25: i32 = 3805;
pub const MIG_VM_READ_LIST: i32 = 3806;
pub const MIG_VM_WRITE_XNU25: i32 = 3807;
pub const MIG_VM_COPY_XNU25: i32 = 3808;
pub const MIG_VM_READ_OVERWRITE_XNU25: i32 = 3809;
pub const MIG_VM_MSYNC_XNU25: i32 = 3810;
pub const MIG_VM_BEHAVIOR_SET_XNU25: i32 = 3811;
pub const MIG_VM_MAP_XNU25: i32 = 3812;
pub const MIG_VM_MACHINE_ATTRIBUTE_XNU25: i32 = 3813;
pub const MIG_VM_REMAP_XNU25: i32 = 3814;
pub const MIG_TASK_WIRE: i32 = 3815;
pub const MIG_MACH_MAKE_MEMORY_ENTRY_VM: i32 = 3816;
pub const MIG_VM_MAP_PAGE_QUERY: i32 = 3817;
pub const MIG_MACH_VM_REGION_INFO: i32 = 3818;
pub const MIG_VM_MAPPED_PAGES_INFO: i32 = 3819;
// 3820: skip;
pub const MIG_VM_REGION_RECURSE_XNU25: i32 = 3821;
pub const MIG_VM_REGION_RECURSE_64_XNU25: i32 = 3822;
pub const MIG_MACH_VM_REGION_INFO_64: i32 = 3823;
pub const MIG_VM_REGION_64_XNU25: i32 = 3824;
pub const MIG_MACH_MAKE_MEMORY_ENTRY_64_VM_XNU25: i32 = 3825;
pub const MIG_VM_MAP_64_XNU25: i32 = 3826;
// 3827..=3829: 3 skip; directives
pub const MIG_VM_PURGABLE_CONTROL_XNU25: i32 = 3830;
pub const MIG_VM_MAP_EXEC_LOCKDOWN_XNU25: i32 = 3831;
pub const MIG_VM_REMAP_NEW_XNU25: i32 = 3832;
pub const MIG_VM_REALLOCATE_XNU25: i32 = 3833;

// ---------------------------------------------------------------------------
// mach_vm.defs (subsystem 4800, KERNEL_SERVER)
// ---------------------------------------------------------------------------

pub const MIG_MACH_VM_BASE: i32 = 4800;
pub const MIG_MACH_VM_ALLOCATE_XNU25: i32 = 4800;
pub const MIG_MACH_VM_DEALLOCATE_XNU25: i32 = 4801;
pub const MIG_MACH_VM_PROTECT_XNU25: i32 = 4802;
pub const MIG_MACH_VM_INHERIT_XNU25: i32 = 4803;
pub const MIG_MACH_VM_READ_XNU25: i32 = 4804;
pub const MIG_MACH_VM_READ_LIST_XNU25: i32 = 4805;
pub const MIG_MACH_VM_WRITE_XNU25: i32 = 4806;
pub const MIG_MACH_VM_COPY_XNU25: i32 = 4807;
pub const MIG_MACH_VM_READ_OVERWRITE_XNU25: i32 = 4808;
pub const MIG_MACH_VM_MSYNC_XNU25: i32 = 4809;
pub const MIG_MACH_VM_BEHAVIOR_SET_XNU25: i32 = 4810;
pub const MIG_MACH_VM_MAP_XNU25: i32 = 4811;
pub const MIG_MACH_VM_MACHINE_ATTRIBUTE_XNU25: i32 = 4812;
pub const MIG_MACH_VM_REMAP_XNU25: i32 = 4813;
pub const MIG_MACH_VM_PAGE_QUERY_XNU25: i32 = 4814;
pub const MIG_MACH_VM_REGION_RECURSE_XNU25: i32 = 4815;
pub const MIG_MACH_VM_REGION_XNU25: i32 = 4816;
pub const MIG_MACH_MAKE_MEMORY_ENTRY_XNU25: i32 = 4817;
pub const MIG_MACH_VM_PURGABLE_CONTROL_XNU25: i32 = 4818;
pub const MIG_MACH_VM_PAGE_INFO_XNU25: i32 = 4819;
pub const MIG_MACH_VM_PAGE_RANGE_QUERY_XNU25: i32 = 4820;
pub const MIG_MACH_VM_REMAP_NEW_XNU25: i32 = 4821;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE_XNU25: i32 = 4822;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH_XNU25: i32 = 4823;
// 4824: skip;
pub const MIG_MACH_VM_RANGE_CREATE_XNU25: i32 = 4825;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE_XNU25: i32 = 4826;
pub const MIG_MACH_VM_UPDATE_POINTERS_WITH_REMOTE_TAGS_XNU25: i32 = 4827;
pub const MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_QUERY_XNU25: i32 = 4828;
pub const MIG_MACH_VM_REALLOCATE_XNU25: i32 = 4829;

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Standard MIG reply message ID convention: `reply_id = request_id + 100`.
#[inline]
pub const fn mig_reply_id(request_id: i32) -> i32 {
    request_id + 100
}

/// Returns `true` if `id` is a `simpleroutine` notification in `notify.defs` (`64..=77`).
#[inline]
pub const fn is_mig_simpleroutine_notify(id: i32) -> bool {
    matches!(
        id,
        MACH_NOTIFY_PORT_DELETED
            | MACH_NOTIFY_SEND_POSSIBLE
            | MACH_NOTIFY_PORT_DESTROYED
            | MACH_NOTIFY_NO_SENDERS
            | MACH_NOTIFY_SEND_ONCE
            | MACH_NOTIFY_DEAD_NAME
    )
}

/// Maps a Darwin 25 core MIG routine ID (`notify`, `exc`, `mach_exc`, `mach_port`,
/// `task`, `thread_act`, `vm_map`, `mach_vm`) to its canonical `.defs` routine name.
pub fn mig_core_routine_name(id: i32) -> Option<&'static str> {
    let name = match id {
        MACH_NOTIFY_PORT_DELETED => "mach_notify_port_deleted",
        MACH_NOTIFY_SEND_POSSIBLE => "mach_notify_send_possible",
        MACH_NOTIFY_PORT_DESTROYED => "mach_notify_port_destroyed",
        MACH_NOTIFY_NO_SENDERS => "mach_notify_no_senders",
        MACH_NOTIFY_SEND_ONCE => "mach_notify_send_once",
        MACH_NOTIFY_DEAD_NAME => "mach_notify_dead_name",
        MIG_EXCEPTION_RAISE => "exception_raise",
        MIG_EXCEPTION_RAISE_STATE => "exception_raise_state",
        MIG_EXCEPTION_RAISE_STATE_IDENTITY => "exception_raise_state_identity",
        MIG_MACH_EXCEPTION_RAISE => "mach_exception_raise",
        MIG_MACH_EXCEPTION_RAISE_STATE => "mach_exception_raise_state",
        MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY => "mach_exception_raise_state_identity",
        MIG_MACH_EXCEPTION_RAISE_IDENTITY_PROTECTED => "mach_exception_raise_identity_protected",
        MIG_MACH_EXCEPTION_RAISE_BACKTRACE => "mach_exception_raise_backtrace",
        MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED => {
            "mach_exception_raise_state_identity_protected"
        }
        MIG_MACH_PORT_NAMES_XNU25 => "mach_port_names",
        MIG_MACH_PORT_TYPE_XNU25 => "mach_port_type",
        MIG_MACH_PORT_ALLOCATE_NAME_XNU25 => "mach_port_allocate_name",
        MIG_MACH_PORT_ALLOCATE_XNU25 => "mach_port_allocate",
        MIG_MACH_PORT_DESTROY_XNU25 => "mach_port_destroy",
        MIG_MACH_PORT_DEALLOCATE_XNU25 => "mach_port_deallocate",
        MIG_MACH_PORT_GET_REFS_XNU25 => "mach_port_get_refs",
        MIG_MACH_PORT_MOD_REFS_XNU25 => "mach_port_mod_refs",
        MIG_MACH_PORT_PEEK_XNU25 => "mach_port_peek",
        MIG_MACH_PORT_SET_MSCOUNT_XNU25 => "mach_port_set_mscount",
        MIG_MACH_PORT_GET_SET_STATUS => "mach_port_get_set_status",
        MIG_MACH_PORT_MOVE_MEMBER => "mach_port_move_member",
        MIG_MACH_PORT_REQUEST_NOTIFICATION_XNU25 => "mach_port_request_notification",
        MIG_MACH_PORT_INSERT_RIGHT_XNU25 => "mach_port_insert_right",
        MIG_MACH_PORT_EXTRACT_RIGHT_XNU25 => "mach_port_extract_right",
        MIG_MACH_PORT_SET_SEQNO_XNU25 => "mach_port_set_seqno",
        MIG_MACH_PORT_GET_ATTRIBUTES_XNU25 => "mach_port_get_attributes",
        MIG_MACH_PORT_SET_ATTRIBUTES_XNU25 => "mach_port_set_attributes",
        MIG_MACH_PORT_ALLOCATE_QOS => "mach_port_allocate_qos",
        MIG_MACH_PORT_ALLOCATE_FULL => "mach_port_allocate_full",
        MIG_TASK_SET_PORT_SPACE => "task_set_port_space",
        MIG_MACH_PORT_GET_SRIGHTS => "mach_port_get_srights",
        MIG_MACH_PORT_SPACE_INFO => "mach_port_space_info",
        MIG_MACH_PORT_DNREQUEST_INFO => "mach_port_dnrequest_info",
        MIG_MACH_PORT_INSERT_MEMBER_XNU25 => "mach_port_insert_member",
        MIG_MACH_PORT_EXTRACT_MEMBER_XNU25 => "mach_port_extract_member",
        MIG_MACH_PORT_GET_CONTEXT_XNU25 => "mach_port_get_context",
        MIG_MACH_PORT_SET_CONTEXT => "mach_port_set_context",
        MIG_MACH_PORT_KOBJECT => "mach_port_kobject",
        MIG_MACH_PORT_CONSTRUCT_XNU25 => "mach_port_construct",
        MIG_MACH_PORT_DESTRUCT_XNU25 => "mach_port_destruct",
        MIG_MACH_PORT_GUARD_XNU25 => "mach_port_guard",
        MIG_MACH_PORT_UNGUARD_XNU25 => "mach_port_unguard",
        MIG_MACH_PORT_SPACE_BASIC_INFO => "mach_port_space_basic_info",
        MIG_MACH_PORT_SPECIAL_REPLY_PORT_RESET_LINK => "mach_port_special_reply_port_reset_link",
        MIG_MACH_PORT_GUARD_WITH_FLAGS => "mach_port_guard_with_flags",
        MIG_MACH_PORT_SWAP_GUARD => "mach_port_swap_guard",
        MIG_MACH_PORT_KOBJECT_DESCRIPTION => "mach_port_kobject_description",
        MIG_MACH_PORT_IS_CONNECTION_FOR_SERVICE => "mach_port_is_connection_for_service",
        MIG_MACH_PORT_GET_SERVICE_PORT_INFO => "mach_port_get_service_port_info",
        MIG_MACH_PORT_ASSERT_ATTRIBUTES => "mach_port_assert_attributes",
        MIG_TASK_TERMINATE_XNU25 => "task_terminate",
        MIG_TASK_THREADS_XNU25 => "task_threads",
        MIG_MACH_PORTS_REGISTER3 => "_kernelrpc_mach_ports_register3",
        MIG_MACH_PORTS_LOOKUP3 => "_kernelrpc_mach_ports_lookup3",
        MIG_TASK_INFO_XNU25 => "task_info",
        MIG_TASK_SET_INFO_XNU25 => "task_set_info",
        MIG_TASK_SUSPEND_XNU25 => "task_suspend",
        MIG_TASK_RESUME_XNU25 => "task_resume",
        MIG_TASK_GET_SPECIAL_PORT_XNU25 => "task_get_special_port",
        MIG_TASK_SET_SPECIAL_PORT_XNU25 => "task_set_special_port",
        MIG_THREAD_CREATE_XNU25 => "thread_create",
        MIG_THREAD_CREATE_RUNNING_XNU25 => "thread_create_running",
        MIG_TASK_SET_EXCEPTION_PORTS_XNU25 => "task_set_exception_ports",
        MIG_TASK_GET_EXCEPTION_PORTS_XNU25 => "task_get_exception_ports",
        MIG_TASK_SWAP_EXCEPTION_PORTS_XNU25 => "task_swap_exception_ports",
        MIG_SEMAPHORE_CREATE_XNU25 => "semaphore_create",
        MIG_SEMAPHORE_DESTROY_XNU25 => "semaphore_destroy",
        MIG_TASK_POLICY_SET_XNU25 => "task_policy_set",
        MIG_TASK_POLICY_GET_XNU25 => "task_policy_get",
        MIG_TASK_GET_STATE => "task_get_state",
        MIG_TASK_SET_STATE => "task_set_state",
        MIG_TASK_SET_PHYS_FOOTPRINT_LIMIT => "task_set_phys_footprint_limit",
        MIG_TASK_SUSPEND2 => "task_suspend2",
        MIG_TASK_RESUME2 => "task_resume2",
        MIG_TASK_PURGABLE_INFO => "task_purgable_info",
        MIG_TASK_GET_MACH_VOUCHER_XNU25 => "task_get_mach_voucher",
        MIG_TASK_SET_MACH_VOUCHER_XNU25 => "task_set_mach_voucher",
        MIG_TASK_SWAP_MACH_VOUCHER_XNU25 => "task_swap_mach_voucher",
        MIG_TASK_GENERATE_CORPSE => "task_generate_corpse",
        MIG_TASK_MAP_CORPSE_INFO => "task_map_corpse_info",
        MIG_TASK_REGISTER_DYLD_IMAGE_INFOS_XNU25 => "task_register_dyld_image_infos",
        MIG_TASK_UNREGISTER_DYLD_IMAGE_INFOS => "task_unregister_dyld_image_infos",
        MIG_TASK_GET_DYLD_IMAGE_INFOS => "task_get_dyld_image_infos",
        MIG_TASK_REGISTER_DYLD_SHARED_CACHE_IMAGE_INFO => {
            "task_register_dyld_shared_cache_image_info"
        }
        MIG_TASK_REGISTER_DYLD_SET_DYLD_STATE => "task_register_dyld_set_dyld_state",
        MIG_TASK_REGISTER_DYLD_GET_PROCESS_STATE => "task_register_dyld_get_process_state",
        MIG_TASK_MAP_CORPSE_INFO_64 => "task_map_corpse_info_64",
        MIG_TASK_INSPECT_XNU25 => "task_inspect",
        MIG_TASK_GET_EXC_GUARD_BEHAVIOR => "task_get_exc_guard_behavior",
        MIG_TASK_SET_EXC_GUARD_BEHAVIOR => "task_set_exc_guard_behavior",
        MIG_TASK_IS_SELF_XNU25 => "_kernelrpc_mach_task_is_self",
        MIG_TASK_DYLD_PROCESS_INFO_NOTIFY_REGISTER => "task_dyld_process_info_notify_register",
        MIG_TASK_CREATE_IDENTITY_TOKEN => "task_create_identity_token",
        MIG_TASK_IDENTITY_TOKEN_GET_TASK_PORT => "task_identity_token_get_task_port",
        MIG_TASK_DYLD_PROCESS_INFO_NOTIFY_DEREGISTER => "task_dyld_process_info_notify_deregister",
        MIG_TASK_GET_EXCEPTION_PORTS_INFO => "task_get_exception_ports_info",
        MIG_TASK_TEST_SYNC_UPCALL => "task_test_sync_upcall",
        MIG_TASK_SET_CORPSE_FORKING_BEHAVIOR => "task_set_corpse_forking_behavior",
        MIG_TASK_TEST_ASYNC_UPCALL_PROPAGATION => "task_test_async_upcall_propagation",
        MIG_TASK_MAP_KCDATA_OBJECT_64 => "task_map_kcdata_object_64",
        MIG_TASK_REGISTER_HARDENED_EXCEPTION_HANDLER => "task_register_hardened_exception_handler",
        MIG_THREAD_TERMINATE_XNU25 => "thread_terminate",
        MIG_ACT_GET_STATE => "act_get_state",
        MIG_ACT_SET_STATE => "act_set_state",
        MIG_THREAD_GET_STATE_XNU25 => "thread_get_state",
        MIG_THREAD_SET_STATE_XNU25 => "thread_set_state",
        MIG_THREAD_SUSPEND_XNU25 => "thread_suspend",
        MIG_THREAD_RESUME_XNU25 => "thread_resume",
        MIG_THREAD_ABORT_XNU25 => "thread_abort",
        MIG_THREAD_ABORT_SAFELY_XNU25 => "thread_abort_safely",
        MIG_THREAD_DEPRESS_ABORT => "thread_depress_abort",
        MIG_THREAD_GET_SPECIAL_PORT_XNU25 => "thread_get_special_port",
        MIG_THREAD_SET_SPECIAL_PORT_XNU25 => "thread_set_special_port",
        MIG_THREAD_INFO_XNU25 => "thread_info",
        MIG_THREAD_SET_EXCEPTION_PORTS => "thread_set_exception_ports",
        MIG_THREAD_GET_EXCEPTION_PORTS => "thread_get_exception_ports",
        MIG_THREAD_SWAP_EXCEPTION_PORTS => "thread_swap_exception_ports",
        MIG_THREAD_POLICY_XNU25 => "_kernelrpc_thread_policy",
        MIG_THREAD_POLICY_SET_XNU25 => "_kernelrpc_thread_policy_set",
        MIG_THREAD_POLICY_GET_XNU25 => "thread_policy_get",
        MIG_THREAD_SET_POLICY_XNU25 => "_kernelrpc_thread_set_policy",
        MIG_THREAD_GET_MACH_VOUCHER_XNU25 => "thread_get_mach_voucher",
        MIG_THREAD_SET_MACH_VOUCHER_XNU25 => "thread_set_mach_voucher",
        MIG_THREAD_SWAP_MACH_VOUCHER_XNU25 => "thread_swap_mach_voucher",
        MIG_THREAD_CONVERT_THREAD_STATE_XNU25 => "thread_convert_thread_state",
        MIG_THREAD_GET_EXCEPTION_PORTS_INFO => "thread_get_exception_ports_info",
        MIG_THREAD_ADOPT_EXCEPTION_HANDLER => "thread_adopt_exception_handler",
        MIG_THREAD_SUSPEND2 => "thread_suspend2",
        MIG_THREAD_RESUME2 => "thread_resume2",
        MIG_VM_REGION_XNU25 => "vm_region",
        MIG_VM_INHERIT_XNU25 => "vm_inherit",
        MIG_VM_READ_XNU25 => "_kernelrpc_vm_read",
        MIG_VM_READ_LIST => "vm_read_list",
        MIG_VM_WRITE_XNU25 => "vm_write",
        MIG_VM_COPY_XNU25 => "vm_copy",
        MIG_VM_READ_OVERWRITE_XNU25 => "vm_read_overwrite",
        MIG_VM_MSYNC_XNU25 => "vm_msync",
        MIG_VM_BEHAVIOR_SET_XNU25 => "vm_behavior_set",
        MIG_VM_MAP_XNU25 => "_kernelrpc_vm_map_external",
        MIG_VM_MACHINE_ATTRIBUTE_XNU25 => "vm_machine_attribute",
        MIG_VM_REMAP_XNU25 => "_kernelrpc_vm_remap_external",
        MIG_TASK_WIRE => "task_wire",
        MIG_MACH_MAKE_MEMORY_ENTRY_VM => "mach_make_memory_entry",
        MIG_VM_MAP_PAGE_QUERY => "vm_map_page_query",
        MIG_MACH_VM_REGION_INFO => "mach_vm_region_info",
        MIG_VM_MAPPED_PAGES_INFO => "vm_mapped_pages_info",
        MIG_VM_REGION_RECURSE_XNU25 => "vm_region_recurse",
        MIG_VM_REGION_RECURSE_64_XNU25 => "vm_region_recurse_64",
        MIG_MACH_VM_REGION_INFO_64 => "mach_vm_region_info_64",
        MIG_VM_REGION_64_XNU25 => "vm_region_64",
        MIG_MACH_MAKE_MEMORY_ENTRY_64_VM_XNU25 => "mach_make_memory_entry_64",
        MIG_VM_MAP_64_XNU25 => "vm_map_64_external",
        MIG_VM_PURGABLE_CONTROL_XNU25 => "_kernelrpc_vm_purgable_control_external",
        MIG_VM_MAP_EXEC_LOCKDOWN_XNU25 => "vm_map_exec_lockdown",
        MIG_VM_REMAP_NEW_XNU25 => "_kernelrpc_vm_remap_new_external",
        MIG_VM_REALLOCATE_XNU25 => "_kernelrpc_vm_reallocate",
        MIG_MACH_VM_ALLOCATE_XNU25 => "_kernelrpc_mach_vm_allocate_external",
        MIG_MACH_VM_DEALLOCATE_XNU25 => "_kernelrpc_mach_vm_deallocate_external",
        MIG_MACH_VM_PROTECT_XNU25 => "_kernelrpc_mach_vm_protect",
        MIG_MACH_VM_INHERIT_XNU25 => "mach_vm_inherit",
        MIG_MACH_VM_READ_XNU25 => "_kernelrpc_mach_vm_read",
        MIG_MACH_VM_READ_LIST_XNU25 => "mach_vm_read_list",
        MIG_MACH_VM_WRITE_XNU25 => "mach_vm_write",
        MIG_MACH_VM_COPY_XNU25 => "mach_vm_copy",
        MIG_MACH_VM_READ_OVERWRITE_XNU25 => "mach_vm_read_overwrite",
        MIG_MACH_VM_MSYNC_XNU25 => "mach_vm_msync",
        MIG_MACH_VM_BEHAVIOR_SET_XNU25 => "mach_vm_behavior_set",
        MIG_MACH_VM_MAP_XNU25 => "_kernelrpc_mach_vm_map_external",
        MIG_MACH_VM_MACHINE_ATTRIBUTE_XNU25 => "mach_vm_machine_attribute",
        MIG_MACH_VM_REMAP_XNU25 => "_kernelrpc_mach_vm_remap_external",
        MIG_MACH_VM_PAGE_QUERY_XNU25 => "mach_vm_page_query",
        MIG_MACH_VM_REGION_RECURSE_XNU25 => "mach_vm_region_recurse",
        MIG_MACH_VM_REGION_XNU25 => "mach_vm_region",
        MIG_MACH_MAKE_MEMORY_ENTRY_XNU25 => "_mach_make_memory_entry",
        MIG_MACH_VM_PURGABLE_CONTROL_XNU25 => "_kernelrpc_mach_vm_purgable_control_external",
        MIG_MACH_VM_PAGE_INFO_XNU25 => "mach_vm_page_info",
        MIG_MACH_VM_PAGE_RANGE_QUERY_XNU25 => "mach_vm_page_range_query",
        MIG_MACH_VM_REMAP_NEW_XNU25 => "_kernelrpc_mach_vm_remap_new_external",
        MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE_XNU25 => {
            "mach_vm_deferred_reclamation_buffer_allocate"
        }
        MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH_XNU25 => {
            "mach_vm_deferred_reclamation_buffer_flush"
        }
        MIG_MACH_VM_RANGE_CREATE_XNU25 => "mach_vm_range_create",
        MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE_XNU25 => {
            "mach_vm_deferred_reclamation_buffer_resize"
        }
        MIG_MACH_VM_UPDATE_POINTERS_WITH_REMOTE_TAGS_XNU25 => {
            "_kernelrpc_mach_vm_update_pointers_with_remote_tags"
        }
        MIG_MACH_VM_DEFERRED_RECLAMATION_BUFFER_QUERY_XNU25 => {
            "mach_vm_deferred_reclamation_buffer_query"
        }
        MIG_MACH_VM_REALLOCATE_XNU25 => "_kernelrpc_mach_vm_reallocate",
        _ => return None,
    };
    Some(name)
}

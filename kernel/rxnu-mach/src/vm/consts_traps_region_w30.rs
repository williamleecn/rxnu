#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) `osfmk/mach/{mach_traps,syscall_sw,vm_region,i386/vm_param}.h`
//! parity constants and pure lookup helpers.

// ---------------------------------------------------------------------------
// osfmk/mach/mach_traps.h & osfmk/mach/syscall_sw.h (negative Mach trap numbers)
// ---------------------------------------------------------------------------

/// Lowest allocated kernel RPC Mach trap slot (`0..=-9` are `kern_invalid`).
pub const MACH_TRAP_KERN_INVALID: i32 = -10;
pub const _KERNELRPC_MACH_VM_ALLOCATE_TRAP: i32 = -10;
pub const _KERNELRPC_MACH_VM_PURGABLE_CONTROL_TRAP: i32 = -11;
pub const _KERNELRPC_MACH_VM_DEALLOCATE_TRAP: i32 = -12;
pub const TASK_DYLD_PROCESS_INFO_NOTIFY_GET_TRAP: i32 = -13;
pub const _KERNELRPC_MACH_VM_PROTECT_TRAP: i32 = -14;
pub const _KERNELRPC_MACH_VM_MAP_TRAP: i32 = -15;
pub const _KERNELRPC_MACH_PORT_ALLOCATE_TRAP: i32 = -16;
pub const _KERNELRPC_MACH_PORT_DEALLOCATE_TRAP: i32 = -18;
pub const _KERNELRPC_MACH_PORT_MOD_REFS_TRAP: i32 = -19;
pub const _KERNELRPC_MACH_PORT_MOVE_MEMBER_TRAP: i32 = -20;
pub const _KERNELRPC_MACH_PORT_INSERT_RIGHT_TRAP: i32 = -21;
pub const _KERNELRPC_MACH_PORT_INSERT_MEMBER_TRAP: i32 = -22;
pub const _KERNELRPC_MACH_PORT_EXTRACT_MEMBER_TRAP: i32 = -23;
pub const _KERNELRPC_MACH_PORT_CONSTRUCT_TRAP: i32 = -24;
pub const _KERNELRPC_MACH_PORT_DESTRUCT_TRAP: i32 = -25;

pub const MACH_REPLY_PORT_TRAP: i32 = -26;
pub const THREAD_SELF_TRAP: i32 = -27;
pub const TASK_SELF_TRAP: i32 = -28;
pub const HOST_SELF_TRAP: i32 = -29;

pub const MACH_MSG_TRAP: i32 = -31;
pub const MACH_MSG_OVERWRITE_TRAP: i32 = -32;
pub const SEMAPHORE_SIGNAL_TRAP: i32 = -33;
pub const SEMAPHORE_SIGNAL_ALL_TRAP: i32 = -34;
pub const SEMAPHORE_SIGNAL_THREAD_TRAP: i32 = -35;
pub const SEMAPHORE_WAIT_TRAP: i32 = -36;
pub const SEMAPHORE_WAIT_SIGNAL_TRAP: i32 = -37;
pub const SEMAPHORE_TIMEDWAIT_TRAP: i32 = -38;
pub const SEMAPHORE_TIMEDWAIT_SIGNAL_TRAP: i32 = -39;

pub const _KERNELRPC_MACH_PORT_GET_ATTRIBUTES_TRAP: i32 = -40;
pub const _KERNELRPC_MACH_PORT_GUARD_TRAP: i32 = -41;
pub const _KERNELRPC_MACH_PORT_UNGUARD_TRAP: i32 = -42;
pub const MACH_GENERATE_ACTIVITY_ID_TRAP: i32 = -43;
pub const TASK_NAME_FOR_PID_TRAP: i32 = -44;
pub const TASK_FOR_PID_TRAP: i32 = -45;
pub const PID_FOR_TASK_TRAP: i32 = -46;
pub const MACH_MSG2_TRAP: i32 = -47;

pub const MACX_SWAPON_TRAP: i32 = -48;
pub const MACX_SWAPOFF_TRAP: i32 = -49;
pub const THREAD_GET_SPECIAL_REPLY_PORT_TRAP: i32 = -50;
pub const MACX_TRIGGERS_TRAP: i32 = -51;
pub const MACX_BACKING_STORE_SUSPEND_TRAP: i32 = -52;
pub const MACX_BACKING_STORE_RECOVERY_TRAP: i32 = -53;

pub const SWTCH_PRI_TRAP: i32 = -59;
pub const SWTCH_TRAP: i32 = -60;
pub const THREAD_SWITCH_TRAP: i32 = -61;
pub const CLOCK_SLEEP_TRAP: i32 = -62;
pub const MACH_VM_RECLAIM_UPDATE_KERNEL_ACCOUNTING_TRAP: i32 = -63;

pub const HOST_CREATE_MACH_VOUCHER_TRAP: i32 = -70;
pub const MACH_VOUCHER_EXTRACT_ATTR_RECIPE_TRAP: i32 = -72;
pub const _KERNELRPC_MACH_PORT_TYPE_TRAP: i32 = -76;
pub const _KERNELRPC_MACH_PORT_REQUEST_NOTIFICATION_TRAP: i32 = -77;

pub const EXCLAVES_CTL_TRAP: i32 = -88;
pub const MACH_TIMEBASE_INFO_TRAP: i32 = -89;
pub const MACH_WAIT_UNTIL_TRAP: i32 = -90;
pub const MK_TIMER_CREATE_TRAP: i32 = -91;
pub const MK_TIMER_DESTROY_TRAP: i32 = -92;
pub const MK_TIMER_ARM_TRAP: i32 = -93;
pub const MK_TIMER_CANCEL_TRAP: i32 = -94;
pub const MK_TIMER_ARM_LEEWAY_TRAP: i32 = -95;
pub const DEBUG_CONTROL_PORT_FOR_PID_TRAP: i32 = -96;
pub const THREAD_SET_X86_64_COMPAT_TRAP: i32 = -108;

// ---------------------------------------------------------------------------
// osfmk/mach/vm_region.h
// ---------------------------------------------------------------------------

pub const VM_REGION_INFO_MAX: usize = 1024;
pub const VM_REGION_INFO_FLAGS_NO_ALIASED: u32 = 0x1;

pub const VM_REGION_SUBMAP_INFO: i32 = 1;
pub const VM_REGION_SUBMAP_SHORT_INFO_64: i32 = 2;
pub const VM_REGION_BASIC_INFO_64: i32 = 9;
pub const VM_REGION_BASIC_INFO: i32 = 10;
pub const VM_REGION_EXTENDED_INFO_LEGACY: i32 = 11;
pub const VM_REGION_TOP_INFO: i32 = 12;
pub const VM_REGION_EXTENDED_INFO: i32 = 13;

pub const SM_COW: u8 = 1;
pub const SM_PRIVATE: u8 = 2;
pub const SM_EMPTY: u8 = 3;
pub const SM_SHARED: u8 = 4;
pub const SM_TRUESHARED: u8 = 5;
pub const SM_PRIVATE_ALIASED: u8 = 6;
pub const SM_SHARED_ALIASED: u8 = 7;
pub const SM_LARGE_PAGE: u8 = 8;

pub const VM_REGION_FLAG_JIT_ENABLED: u16 = 0x1;
pub const VM_REGION_FLAG_TPRO_ENABLED: u16 = 0x2;
pub const VM_REGION_FLAG_MTE_ENABLED: u16 = 0x4;
pub const VM_MAP_ENTRY_MAX: usize = 256;

/// LP64 `natural_t` (`sizeof(int) = 4`) word counts under `#pragma pack(push, 4)`.
pub const VM_REGION_BASIC_INFO_COUNT_64: u32 = 9;
pub const VM_REGION_BASIC_INFO_COUNT: u32 = 8;
pub const VM_REGION_EXTENDED_INFO_COUNT_LEGACY: u32 = 8;
pub const VM_REGION_EXTENDED_INFO_COUNT: u32 = 9;
pub const VM_REGION_TOP_INFO_COUNT: u32 = 5;
pub const VM_REGION_SUBMAP_INFO_COUNT: u32 = 15;
pub const VM_REGION_SUBMAP_INFO_V0_COUNT_64: u32 = 16;
pub const VM_REGION_SUBMAP_INFO_V1_COUNT_64: u32 = 17;
pub const VM_REGION_SUBMAP_INFO_V2_COUNT_64: u32 = 19;
pub const VM_REGION_SUBMAP_INFO_COUNT_64: u32 = VM_REGION_SUBMAP_INFO_V2_COUNT_64;
pub const VM_REGION_SUBMAP_SHORT_INFO_COUNT_64: u32 = 12;

// ---------------------------------------------------------------------------
// osfmk/mach/i386/vm_param.h
// ---------------------------------------------------------------------------

pub const I386_PGBYTES: usize = 4096;
pub const I386_PGSHIFT: u32 = 12;
pub const I386_LPGBYTES: usize = 2 * 1024 * 1024;
pub const I386_LPGSHIFT: u32 = 21;

pub const VM_MIN_ADDRESS: u64 = 0x0000_0000_0000_0000;
pub const VM_MIN_ADDRESS64: u64 = 0x0000_0000_0000_0000;
pub const VM_MAX_ADDRESS: u64 = 0x0000_0000_FFE0_0000;
pub const VM_USRSTACK64: u64 = 0x0000_7FF7_BFF0_0000;
pub const VM_MAX_PAGE_ADDRESS: u64 = 0x0000_7FFF_FFE0_0000;
pub const VM_MAX_USER_PAGE_ADDRESS: u64 = 0x0000_7FFF_FFFF_F000;
pub const MACH_VM_MIN_ADDRESS: u64 = 0x0000_0000_0000_0000;
pub const MACH_VM_MAX_ADDRESS: u64 = VM_MAX_PAGE_ADDRESS;

/// Returns the canonical Darwin 25 Mach trap name for a negative trap number.
pub const fn mach_trap_name_darwin25(trap_no: i32) -> Option<&'static str> {
    match trap_no {
        _KERNELRPC_MACH_VM_ALLOCATE_TRAP => Some("_kernelrpc_mach_vm_allocate_trap"),
        _KERNELRPC_MACH_VM_PURGABLE_CONTROL_TRAP => Some("_kernelrpc_mach_vm_purgable_control_trap"),
        _KERNELRPC_MACH_VM_DEALLOCATE_TRAP => Some("_kernelrpc_mach_vm_deallocate_trap"),
        TASK_DYLD_PROCESS_INFO_NOTIFY_GET_TRAP => Some("task_dyld_process_info_notify_get"),
        _KERNELRPC_MACH_VM_PROTECT_TRAP => Some("_kernelrpc_mach_vm_protect_trap"),
        _KERNELRPC_MACH_VM_MAP_TRAP => Some("_kernelrpc_mach_vm_map_trap"),
        _KERNELRPC_MACH_PORT_ALLOCATE_TRAP => Some("_kernelrpc_mach_port_allocate_trap"),
        _KERNELRPC_MACH_PORT_DEALLOCATE_TRAP => Some("_kernelrpc_mach_port_deallocate_trap"),
        _KERNELRPC_MACH_PORT_MOD_REFS_TRAP => Some("_kernelrpc_mach_port_mod_refs_trap"),
        _KERNELRPC_MACH_PORT_MOVE_MEMBER_TRAP => Some("_kernelrpc_mach_port_move_member_trap"),
        _KERNELRPC_MACH_PORT_INSERT_RIGHT_TRAP => Some("_kernelrpc_mach_port_insert_right_trap"),
        _KERNELRPC_MACH_PORT_INSERT_MEMBER_TRAP => Some("_kernelrpc_mach_port_insert_member_trap"),
        _KERNELRPC_MACH_PORT_EXTRACT_MEMBER_TRAP => Some("_kernelrpc_mach_port_extract_member_trap"),
        _KERNELRPC_MACH_PORT_CONSTRUCT_TRAP => Some("_kernelrpc_mach_port_construct_trap"),
        _KERNELRPC_MACH_PORT_DESTRUCT_TRAP => Some("_kernelrpc_mach_port_destruct_trap"),
        MACH_REPLY_PORT_TRAP => Some("mach_reply_port"),
        THREAD_SELF_TRAP => Some("thread_self_trap"),
        TASK_SELF_TRAP => Some("task_self_trap"),
        HOST_SELF_TRAP => Some("host_self_trap"),
        MACH_MSG_TRAP => Some("mach_msg_trap"),
        MACH_MSG_OVERWRITE_TRAP => Some("mach_msg_overwrite_trap"),
        SEMAPHORE_SIGNAL_TRAP => Some("semaphore_signal_trap"),
        SEMAPHORE_SIGNAL_ALL_TRAP => Some("semaphore_signal_all_trap"),
        SEMAPHORE_SIGNAL_THREAD_TRAP => Some("semaphore_signal_thread_trap"),
        SEMAPHORE_WAIT_TRAP => Some("semaphore_wait_trap"),
        SEMAPHORE_WAIT_SIGNAL_TRAP => Some("semaphore_wait_signal_trap"),
        SEMAPHORE_TIMEDWAIT_TRAP => Some("semaphore_timedwait_trap"),
        SEMAPHORE_TIMEDWAIT_SIGNAL_TRAP => Some("semaphore_timedwait_signal_trap"),
        _KERNELRPC_MACH_PORT_GET_ATTRIBUTES_TRAP => Some("_kernelrpc_mach_port_get_attributes_trap"),
        _KERNELRPC_MACH_PORT_GUARD_TRAP => Some("_kernelrpc_mach_port_guard_trap"),
        _KERNELRPC_MACH_PORT_UNGUARD_TRAP => Some("_kernelrpc_mach_port_unguard_trap"),
        MACH_GENERATE_ACTIVITY_ID_TRAP => Some("mach_generate_activity_id"),
        TASK_NAME_FOR_PID_TRAP => Some("task_name_for_pid"),
        TASK_FOR_PID_TRAP => Some("task_for_pid"),
        PID_FOR_TASK_TRAP => Some("pid_for_task"),
        MACH_MSG2_TRAP => Some("mach_msg2_trap"),
        MACX_SWAPON_TRAP => Some("macx_swapon"),
        MACX_SWAPOFF_TRAP => Some("macx_swapoff"),
        THREAD_GET_SPECIAL_REPLY_PORT_TRAP => Some("thread_get_special_reply_port"),
        MACX_TRIGGERS_TRAP => Some("macx_triggers"),
        MACX_BACKING_STORE_SUSPEND_TRAP => Some("macx_backing_store_suspend"),
        MACX_BACKING_STORE_RECOVERY_TRAP => Some("macx_backing_store_recovery"),
        SWTCH_PRI_TRAP => Some("swtch_pri"),
        SWTCH_TRAP => Some("swtch"),
        THREAD_SWITCH_TRAP => Some("syscall_thread_switch"),
        CLOCK_SLEEP_TRAP => Some("clock_sleep_trap"),
        MACH_VM_RECLAIM_UPDATE_KERNEL_ACCOUNTING_TRAP => {
            Some("mach_vm_reclaim_update_kernel_accounting_trap")
        }
        HOST_CREATE_MACH_VOUCHER_TRAP => Some("host_create_mach_voucher_trap"),
        MACH_VOUCHER_EXTRACT_ATTR_RECIPE_TRAP => Some("mach_voucher_extract_attr_recipe_trap"),
        _KERNELRPC_MACH_PORT_TYPE_TRAP => Some("_kernelrpc_mach_port_type_trap"),
        _KERNELRPC_MACH_PORT_REQUEST_NOTIFICATION_TRAP => {
            Some("_kernelrpc_mach_port_request_notification_trap")
        }
        EXCLAVES_CTL_TRAP => Some("_exclaves_ctl_trap"),
        MACH_TIMEBASE_INFO_TRAP => Some("mach_timebase_info_trap"),
        MACH_WAIT_UNTIL_TRAP => Some("mach_wait_until"),
        MK_TIMER_CREATE_TRAP => Some("mk_timer_create"),
        MK_TIMER_DESTROY_TRAP => Some("mk_timer_destroy"),
        MK_TIMER_ARM_TRAP => Some("mk_timer_arm"),
        MK_TIMER_CANCEL_TRAP => Some("mk_timer_cancel"),
        MK_TIMER_ARM_LEEWAY_TRAP => Some("mk_timer_arm_leeway"),
        DEBUG_CONTROL_PORT_FOR_PID_TRAP => Some("debug_control_port_for_pid"),
        THREAD_SET_X86_64_COMPAT_TRAP => Some("thread_set_x86_64_compat"),
        _ => None,
    }
}

/// Returns the canonical Darwin 25 `vm_region` share-mode name (`SM_*`).
pub const fn vm_region_share_mode_name(sm: u8) -> Option<&'static str> {
    match sm {
        SM_COW => Some("SM_COW"),
        SM_PRIVATE => Some("SM_PRIVATE"),
        SM_EMPTY => Some("SM_EMPTY"),
        SM_SHARED => Some("SM_SHARED"),
        SM_TRUESHARED => Some("SM_TRUESHARED"),
        SM_PRIVATE_ALIASED => Some("SM_PRIVATE_ALIASED"),
        SM_SHARED_ALIASED => Some("SM_SHARED_ALIASED"),
        SM_LARGE_PAGE => Some("SM_LARGE_PAGE"),
        _ => None,
    }
}

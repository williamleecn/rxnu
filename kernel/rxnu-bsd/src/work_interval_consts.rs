//! Stage M67 (`v12.2.0`) & Wave 24 Track 6 (Phase 145) — Darwin `work_interval_ctl`
//! (`#499`, `xnu-12377.121.6/bsd/sys/work_interval.h`)
//! & `kqueue_workloop_ctl` (`#530`, `xnu/bsd/pthread/workqueue_syscalls.h`) Constants.

pub const WORK_INTERVAL_OPERATION_CREATE: u32 = 0x0000_0001;
pub const WORK_INTERVAL_OPERATION_DESTROY: u32 = 0x0000_0002;
pub const WORK_INTERVAL_OPERATION_NOTIFY: u32 = 0x0000_0003;
pub const WORK_INTERVAL_OPERATION_CREATE2: u32 = 0x0000_0004;
pub const WORK_INTERVAL_OPERATION_JOIN: u32 = 0x0000_0005;
pub const WORK_INTERVAL_OPERATION_START: u32 = 0x0000_0006;
pub const WORK_INTERVAL_OPERATION_UPDATE: u32 = 0x0000_0007;
pub const WORK_INTERVAL_OPERATION_FINISH: u32 = 0x0000_0008;
pub const WORK_INTERVAL_OPERATION_GET_FLAGS: u32 = 0x0000_0009;
pub const WORK_INTERVAL_OPERATION_SET_NAME: u32 = 0x0000_000A;
pub const WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID: u32 = 0x0000_000B;

pub const WORK_INTERVAL_NAME_MAX: usize = 32;
pub const WORK_INTERVAL_WORKLOAD_ID_NAME_MAX: usize = 64;

/// Flags passed in `work_interval_workload_id_params::wlidp_flags` (`xnu/bsd/sys/work_interval.h`).
pub const WORK_INTERVAL_WORKLOAD_ID_HAS_ID: u32 = 1 << 0;
pub const WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED: u32 = 1 << 1;
pub const WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL: u32 = 1 << 2;
/// Work interval is allowed to provide complexity values per frame as part of `{start, update, finish}`.
pub const WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED: u32 = 1 << 3;
/// Flags allowed to be passed in from userspace as part of `kern_work_interval_set_workload_id()`.
pub const WORK_INTERVAL_SET_WORKLOAD_ID_FLAGS_MASK: u32 = WORK_INTERVAL_WORKLOAD_ID_RT_CRITICAL
    | WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED
    | WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED;
/// Marker that work interval was joined before workload ID was set (`XNU_KERNEL_PRIVATE`).
pub const WORK_INTERVAL_WORKLOAD_ID_ALREADY_JOINED: u32 = 1 << 31;

pub const WORK_INTERVAL_FLAG_JOINABLE: u32 = 0x0000_0001;
pub const WORK_INTERVAL_FLAG_GROUP: u32 = 0x0000_0002;
pub const WORK_INTERVAL_FLAG_UNRESTRICTED: u32 = 0x0000_0004;
pub const WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN: u32 = 0x0000_0008;
pub const WORK_INTERVAL_FLAG_ENABLE_DEFERRED_FINISH: u32 = 0x0000_0010;
pub const WORK_INTERVAL_FLAG_IGNORED: u32 = 0x0000_0020;
pub const WORK_INTERVAL_FLAG_FINISH_AT_DEADLINE: u32 = 0x0000_0040;
pub const WORK_INTERVAL_FLAG_HAS_WORKLOAD_ID: u32 = 0x0000_0080;
pub const WORK_INTERVAL_FLAG_ENABLE_TELEMETRY_DATA: u32 = 0x0000_0100;

/// Bitmask of all defined `WORK_INTERVAL_FLAG_*` bits (`0x0000_01FF`).
pub const WORK_INTERVAL_FLAG_KNOWN_MASK: u32 = WORK_INTERVAL_FLAG_JOINABLE
    | WORK_INTERVAL_FLAG_GROUP
    | WORK_INTERVAL_FLAG_UNRESTRICTED
    | WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN
    | WORK_INTERVAL_FLAG_ENABLE_DEFERRED_FINISH
    | WORK_INTERVAL_FLAG_IGNORED
    | WORK_INTERVAL_FLAG_FINISH_AT_DEADLINE
    | WORK_INTERVAL_FLAG_HAS_WORKLOAD_ID
    | WORK_INTERVAL_FLAG_ENABLE_TELEMETRY_DATA;

pub const WORK_INTERVAL_TYPE_MASK: u32 = 0xF000_0000;
pub const WORK_INTERVAL_TYPE_DEFAULT: u32 = 0x0 << 28;
pub const WORK_INTERVAL_TYPE_COREAUDIO: u32 = 0x1 << 28;
pub const WORK_INTERVAL_TYPE_COREANIMATION: u32 = 0x2 << 28;
pub const WORK_INTERVAL_TYPE_CA_RENDER_SERVER: u32 = 0x2 << 28;
pub const WORK_INTERVAL_TYPE_CA_CLIENT: u32 = 0x3 << 28;
pub const WORK_INTERVAL_TYPE_HID_DELIVERY: u32 = 0x4 << 28;
pub const WORK_INTERVAL_TYPE_COREMEDIA: u32 = 0x5 << 28;
pub const WORK_INTERVAL_TYPE_ARKIT: u32 = 0x6 << 28;
pub const WORK_INTERVAL_TYPE_FRAME_COMPOSITOR: u32 = 0x7 << 28;
pub const WORK_INTERVAL_TYPE_LAST: u32 = 0xF << 28;

/// Extracts the `WORK_INTERVAL_TYPE_*` field from a `work_interval_create()` flags word.
#[inline]
pub const fn work_interval_type_of(flags: u32) -> u32 {
    flags & WORK_INTERVAL_TYPE_MASK
}

/// Returns `true` when `ty` is a valid defined `WORK_INTERVAL_TYPE_*` value
/// (`xnu-12377.121.6/bsd/sys/work_interval.h`).
#[inline]
pub const fn is_valid_work_interval_type(ty: u32) -> bool {
    matches!(
        ty,
        WORK_INTERVAL_TYPE_DEFAULT
            | WORK_INTERVAL_TYPE_COREAUDIO
            | WORK_INTERVAL_TYPE_COREANIMATION
            | WORK_INTERVAL_TYPE_CA_CLIENT
            | WORK_INTERVAL_TYPE_HID_DELIVERY
            | WORK_INTERVAL_TYPE_COREMEDIA
            | WORK_INTERVAL_TYPE_ARKIT
            | WORK_INTERVAL_TYPE_FRAME_COMPOSITOR
    )
}

/// Returns `true` if `flags`'s type is allowed to specify `WORK_INTERVAL_FLAG_UNRESTRICTED`
/// (`COREAUDIO`, `CA_CLIENT`, or `DEFAULT` per `xnu-12377.121.6/bsd/sys/work_interval.h`).
#[inline]
pub const fn work_interval_allows_unrestricted(flags: u32) -> bool {
    matches!(
        work_interval_type_of(flags),
        WORK_INTERVAL_TYPE_DEFAULT | WORK_INTERVAL_TYPE_COREAUDIO | WORK_INTERVAL_TYPE_CA_CLIENT
    )
}

/// Returns `true` when `op` is a valid `WORK_INTERVAL_OPERATION_*` code (`1..=11`).
#[inline]
pub const fn is_valid_work_interval_operation(op: u32) -> bool {
    op >= WORK_INTERVAL_OPERATION_CREATE && op <= WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID
}

pub const WORK_INTERVAL_NOTIFICATION_SIZE: usize = 40;
pub const WORK_INTERVAL_CREATE_PARAMS_SIZE: usize = 16;
pub const WORK_INTERVAL_WORKLOAD_ID_PARAMS_SIZE: usize = 32;
pub const WORK_INTERVAL_INSTANCE_DATA_SIZE: usize = 96;

/// Number of 64-byte cache-line-aligned `IrqRwLock` shards backing `WorkIntervalSubsystem`.
pub const WORK_INTERVAL_SHARDS: usize = 16;

/// `kqueue_workloop_ctl` (`#530`) commands & flags (`xnu/bsd/pthread/workqueue_syscalls.h`).
pub const KQ_WORKLOOP_CREATE: u64 = 0x01;
pub const KQ_WORKLOOP_DESTROY: u64 = 0x02;

pub const KQ_WORKLOOP_CREATE_SCHED_PRI: i32 = 0x01;
pub const KQ_WORKLOOP_CREATE_SCHED_POL: i32 = 0x02;
pub const KQ_WORKLOOP_CREATE_CPU_PERCENT: i32 = 0x04;
pub const KQ_WORKLOOP_CREATE_WORK_INTERVAL: i32 = 0x08;
pub const KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD: i32 = 0x10;

/// Packed `struct kqueue_workloop_params` wire size (`36` bytes).
pub const KQUEUE_WORKLOOP_PARAMS_SIZE: usize = 36;

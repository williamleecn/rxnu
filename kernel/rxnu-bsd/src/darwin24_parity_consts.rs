#![forbid(unsafe_code)]

//! Stage M125 (`v24.0.0` Major Architecture GA — 125th Milestone & 25 Intel VT-d IOMMU Domains) —
//! Darwin 24.2 Mach Port Guard Strict Enforcement (`MPG_STRICT` / `MPG_IMMOVABLE_RECEIVE`,
//! `EXC_GUARD` `GUARD_TYPE_MACH_PORT`, `Trap -41` / `Trap -42`), 4-Tier `TASK_PORT_FLAVOR_*`
//! Capability Isolation Matrix (`osfmk/mach/task_inspect.h`), `Commpage v14` Continuous Time
//! Calibration, and `sysctl [1, 206]` (`kern.darwin24_parity_summary`) Constants & Types.

/// Raw `x86_64` Mach trap selector for `Trap -41` (`_kernelrpc_mach_port_guard_trap`).
pub const MACH_TRAP_PORT_GUARD_RAW: u64 = 0x0100_0029;

/// Raw `x86_64` Mach trap selector for `Trap -42` (`_kernelrpc_mach_port_unguard_trap`).
pub const MACH_TRAP_PORT_UNGUARD_RAW: u64 = 0x0100_002A;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.darwin24_parity_summary` (`[1, 206]`).
pub const KERN_DARWIN24_PARITY_SUMMARY_OID: i32 = 206;

/// Stage M125 (`Phase XXV`) Major Architecture GA release tag (`"v24.0.0"`).
pub const RXNU_V24_RELEASE_TAG: &str = "v24.0.0";

/// Cumulative completed RXNU milestone count at `v24.0.0` GA (`125`).
pub const RXNU_V24_MILESTONE_COUNT: u32 = 125;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v24.0.0` GA (`25`).
pub const RXNU_V24_VTD_DOMAINS: u32 = 25;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v24.0.0` GA (`455`).
pub const RXNU_V24_BSD_SYSCALL_PARITY: u32 = 455;

/// Darwin `osfmk/mach/port.h` unflagged Mach port guard bitmask (`0x00`).
pub const MPG_NONE: u32 = 0x00;

/// Darwin `osfmk/mach/port.h` strict Mach port guard flag forbidding unguarded destroy (`0x01`).
pub const MPG_STRICT: u32 = 0x01;

/// Darwin `osfmk/mach/port.h` immovable receive right guard flag forbidding receive move (`0x02`).
pub const MPG_IMMOVABLE_RECEIVE: u32 = 0x02;

/// Combined valid `MPG_*` Mach port guard flags mask (`MPG_STRICT | MPG_IMMOVABLE_RECEIVE`).
pub const MPG_VALID_FLAGS_MASK: u32 = MPG_STRICT | MPG_IMMOVABLE_RECEIVE;

/// Darwin `EXC_GUARD` guard target type for Mach ports (`GUARD_TYPE_MACH_PORT = 1`).
pub const GUARD_TYPE_MACH_PORT: u32 = 1;

/// Darwin `kGUARD_EXC_DESTROY` (`1`): attempted destruction of an `MPG_STRICT` guarded port.
pub const KGUARD_EXC_DESTROY: u32 = 1;

/// Darwin `kGUARD_EXC_MOD_REFS` (`2`): invalid reference-count modification on a guarded port.
pub const KGUARD_EXC_MOD_REFS: u32 = 2;

/// Darwin `kGUARD_EXC_INVALID_VALUE` (`4`): mismatched guard context supplied to unguard.
pub const KGUARD_EXC_INVALID_VALUE: u32 = 4;

/// Darwin `kGUARD_EXC_IMMOVABLE` (`1 << 6` = `64`): attempted move of an `MPG_IMMOVABLE_RECEIVE` right.
pub const KGUARD_EXC_IMMOVABLE: u32 = 1 << 6;

/// Bounded forensic ring capacity for recorded `EXC_GUARD` `MachPortGuardExcRecord` entries (`32`).
pub const EXC_GUARD_RING_CAPACITY: usize = 32;

/// Canonical `KernReturn` returned when `unguard_port_raw` receives a mismatched guard context (`KERN_INVALID_VALUE = 18`).
pub const KERN_PORT_GUARD_MISMATCH: rxnu_mach::KernReturn = rxnu_mach::KernReturn::InvalidValue;

/// Canonical `KernReturn` returned when destroying/moving a guarded port violates `MPG_STRICT` or `MPG_IMMOVABLE_RECEIVE`.
pub const KERN_PORT_GUARD_VIOLATION: rxnu_mach::KernReturn = rxnu_mach::KernReturn::InvalidRight;

/// Canonical `KernReturn` returned when a task port flavor lacks capability for `required_op` (`KERN_NO_ACCESS = 8`).
pub const KERN_TASK_CAP_DENIED: rxnu_mach::KernReturn = rxnu_mach::KernReturn::NoAccess;

/// Darwin `TASK_FLAVOR_CONTROL` (`0`): full task control (VM read/write/protect/allocate + thread control).
pub const TASK_PORT_FLAVOR_CONTROL: u32 = 0;

/// Darwin `TASK_FLAVOR_READ` (`1`): read-only VM inspection + task info (no VM mutation or thread control).
pub const TASK_PORT_FLAVOR_READ: u32 = 1;

/// Darwin `TASK_FLAVOR_INSPECT` (`2`): `task_info` / `pid_for_task` metadata inspection only (no VM read/write).
pub const TASK_PORT_FLAVOR_INSPECT: u32 = 2;

/// Darwin `TASK_FLAVOR_NAME` (`3`): unprivileged task identity token only.
pub const TASK_PORT_FLAVOR_NAME: u32 = 3;

/// Alias matching `osfmk/mach/task_inspect.h` `TASK_FLAVOR_CONTROL` (`0`).
pub const TASK_FLAVOR_CONTROL: u32 = TASK_PORT_FLAVOR_CONTROL;

/// Alias matching `osfmk/mach/task_inspect.h` `TASK_FLAVOR_READ` (`1`).
pub const TASK_FLAVOR_READ: u32 = TASK_PORT_FLAVOR_READ;

/// Alias matching `osfmk/mach/task_inspect.h` `TASK_FLAVOR_INSPECT` (`2`).
pub const TASK_FLAVOR_INSPECT: u32 = TASK_PORT_FLAVOR_INSPECT;

/// Alias matching `osfmk/mach/task_inspect.h` `TASK_FLAVOR_NAME` (`3`).
pub const TASK_FLAVOR_NAME: u32 = TASK_PORT_FLAVOR_NAME;

/// Task capability tier `0`: identity-only operation (`mach_port_names` / equality comparison).
pub const TASK_CAP_OP_NAME_ONLY: u32 = 0;

/// Task capability tier `1`: non-VM metadata inspection (`task_info`, `pid_for_task`).
pub const TASK_CAP_OP_INSPECT: u32 = 1;

/// Task capability tier `2`: read-only virtual memory inspection (`mach_vm_read`, `mach_vm_region`).
pub const TASK_CAP_OP_VM_READ: u32 = 2;

/// Task capability tier `3`: full task & VM mutation (`mach_vm_write`, `mach_vm_protect`, `mach_vm_allocate`, thread control).
pub const TASK_CAP_OP_CONTROL_MUTATE: u32 = 3;

/// Maximum valid `TASK_PORT_FLAVOR_*` selector (`3`).
pub const TASK_PORT_FLAVOR_MAX: u32 = TASK_PORT_FLAVOR_NAME;

/// Maximum valid `TASK_CAP_OP_*` capability tier (`3`).
pub const TASK_CAP_OP_MAX: u32 = TASK_CAP_OP_CONTROL_MUTATE;

/// Returns the maximum `TASK_CAP_OP_*` tier permitted by `port_flavor` per Darwin 24.2
/// `osfmk/kern/ipc_tt.c` 4-tier `TASK_FLAVOR_*` isolation rules, or `None` if `port_flavor > 3`.
#[inline]
pub const fn max_allowed_op_for_task_flavor(port_flavor: u32) -> Option<u32> {
    match port_flavor {
        TASK_PORT_FLAVOR_CONTROL => Some(TASK_CAP_OP_CONTROL_MUTATE),
        TASK_PORT_FLAVOR_READ => Some(TASK_CAP_OP_VM_READ),
        TASK_PORT_FLAVOR_INSPECT => Some(TASK_CAP_OP_INSPECT),
        TASK_PORT_FLAVOR_NAME => Some(TASK_CAP_OP_NAME_ONLY),
        _ => None,
    }
}

/// Active per-`(pid, port_name)` Mach port guard state installed by `Trap -41` / `guard_port_raw`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MachPortGuardEntry {
    pub context: u64,
    pub flags: u32,
}

/// Forensic `EXC_GUARD` (`GUARD_TYPE_MACH_PORT`) violation record captured in the 32-slot ring.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MachPortGuardExcRecord {
    pub pid: u32,
    pub port_name: u32,
    pub exc_flavor: u32,
    pub attempted_ctx: u64,
}

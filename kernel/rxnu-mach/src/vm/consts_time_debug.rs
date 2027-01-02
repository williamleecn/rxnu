#![forbid(unsafe_code)]

//! Authentic Darwin 25 (`xnu-12377.121.6`) `osfmk/mach/mach_time.h`,
//! `osfmk/mach/kmod.h`, and `osfmk/kern/debug.h` constants and pure helpers.

// ---------------------------------------------------------------------------
// osfmk/mach/mach_time.h
// ---------------------------------------------------------------------------

/// Darwin 25 `struct mach_timebase_info` (`mach_timebase_info_data_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MachTimebaseInfo {
    pub numer: u32,
    pub denom: u32,
}

impl MachTimebaseInfo {
    #[inline]
    pub const fn new(numer: u32, denom: u32) -> Self {
        Self { numer, denom }
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.numer != 0 && self.denom != 0
    }

    #[inline]
    pub const fn abs_to_nanos(self, abs: u64) -> Option<u64> {
        mach_absolute_to_nanos_u128(abs, self.numer, self.denom)
    }

    #[inline]
    pub const fn nanos_to_abs(self, nanos: u64) -> Option<u64> {
        nanos_to_mach_absolute_u128(nanos, self.numer, self.denom)
    }
}

/// Overflow-safe 128-bit conversion from `mach_absolute_time()` ticks to nanoseconds.
/// Returns `None` if `denom == 0` or if the result overflows `u64`.
#[inline]
pub const fn mach_absolute_to_nanos_u128(abs: u64, numer: u32, denom: u32) -> Option<u64> {
    if denom == 0 {
        return None;
    }
    let res = (abs as u128) * (numer as u128) / (denom as u128);
    if res > u64::MAX as u128 {
        None
    } else {
        Some(res as u64)
    }
}

/// Overflow-safe 128-bit conversion from nanoseconds to `mach_absolute_time()` ticks.
/// Returns `None` if `numer == 0` or if the result overflows `u64`.
#[inline]
pub const fn nanos_to_mach_absolute_u128(nanos: u64, numer: u32, denom: u32) -> Option<u64> {
    if numer == 0 {
        return None;
    }
    let res = (nanos as u128) * (denom as u128) / (numer as u128);
    if res > u64::MAX as u128 {
        None
    } else {
        Some(res as u64)
    }
}

// ---------------------------------------------------------------------------
// osfmk/mach/kmod.h
// ---------------------------------------------------------------------------

pub const KMOD_MAX_NAME: usize = 64;
pub const KMOD_INFO_VERSION: i32 = 1;
pub const KMOD_RETURN_SUCCESS: i32 = 0; // KERN_SUCCESS
pub const KMOD_RETURN_FAILURE: i32 = 5; // KERN_FAILURE

/// `KERNEL_PRIVATE` DTrace per-kext flags (`CONFIG_DTRACE`).
pub const KMOD_DTRACE_FORCE_INIT: u32 = 0x01;
pub const KMOD_DTRACE_STATIC_KEXT: u32 = 0x02;
pub const KMOD_DTRACE_NO_KERNEL_SYMS: u32 = 0x04;

/// Returns `true` if a kmod name byte slice fits inside `KMOD_MAX_NAME` including NUL terminator.
#[inline]
pub const fn is_valid_kmod_name_len(len_without_nul: usize) -> bool {
    len_without_nul < KMOD_MAX_NAME
}

// ---------------------------------------------------------------------------
// osfmk/kern/debug.h
// ---------------------------------------------------------------------------

/// Debug boot-arg flags (`osfmk/kern/debug.h`).
pub const DB_HALT: u32 = 0x1;
pub const DB_PRT: u32 = 0x2;
pub const DB_NMI: u32 = 0x4;
pub const DB_KPRT: u32 = 0x8;
pub const DB_KDB: u32 = 0x10;
pub const DB_ARP: u32 = 0x40;
pub const DB_KDP_BP_DIS: u32 = 0x80;
pub const DB_KDP_GETC_ENA: u32 = 0x200;
pub const DB_KERN_DUMP_ON_PANIC: u32 = 0x400;
pub const DB_KERN_DUMP_ON_NMI: u32 = 0x800;
pub const DB_DBG_POST_CORE: u32 = 0x1000;
pub const DB_PANICLOG_DUMP: u32 = 0x2000;
pub const DB_REBOOT_POST_CORE: u32 = 0x4000;
pub const DB_NMI_BTN_ENA: u32 = 0x8000;
pub const DB_DISABLE_LOCAL_CORE: u32 = 0x20000;
pub const DB_DISABLE_GZIP_CORE: u32 = 0x40000;
pub const DB_DISABLE_CROSS_PANIC: u32 = 0x80000;
pub const DB_REBOOT_ALWAYS: u32 = 0x100000;
pub const DB_DISABLE_STACKSHOT_TO_DISK: u32 = 0x200000;
pub const DB_DEBUG_IP_INIT: u32 = 0x400000;
pub const DB_SOC_HALT_ENABLE: u32 = 0x800000;

pub const DB_KNOWN_BOOT_ARGS_MASK: u32 = DB_HALT
    | DB_PRT
    | DB_NMI
    | DB_KPRT
    | DB_KDB
    | DB_ARP
    | DB_KDP_BP_DIS
    | DB_KDP_GETC_ENA
    | DB_KERN_DUMP_ON_PANIC
    | DB_KERN_DUMP_ON_NMI
    | DB_DBG_POST_CORE
    | DB_PANICLOG_DUMP
    | DB_REBOOT_POST_CORE
    | DB_NMI_BTN_ENA
    | DB_DISABLE_LOCAL_CORE
    | DB_DISABLE_GZIP_CORE
    | DB_DISABLE_CROSS_PANIC
    | DB_REBOOT_ALWAYS
    | DB_DISABLE_STACKSHOT_TO_DISK
    | DB_DEBUG_IP_INIT
    | DB_SOC_HALT_ENABLE;

/// 64-bit debugger option masks (`osfmk/kern/debug.h`).
pub const DEBUGGER_OPTION_NONE: u64 = 0x0;
pub const DEBUGGER_OPTION_PANICLOGANDREBOOT: u64 = 0x1;
pub const DEBUGGER_OPTION_INITPROC_PANIC: u64 = 0x20;
pub const DEBUGGER_OPTION_COMPANION_PROC_INITIATED_PANIC: u64 = 0x40;
pub const DEBUGGER_OPTION_SKIP_LOCAL_COREDUMP: u64 = 0x80;
pub const DEBUGGER_OPTION_ATTEMPTCOREDUMPANDREBOOT: u64 = 0x100;
pub const DEBUGGER_INTERNAL_OPTION_THREAD_BACKTRACE: u64 = 0x200;
pub const DEBUGGER_OPTION_PRINT_CPU_USAGE_PANICLOG: u64 = 0x400;
pub const DEBUGGER_OPTION_SKIP_PANICEND_CALLOUTS: u64 = 0x800;
pub const DEBUGGER_OPTION_SYNC_ON_PANIC_UNSAFE: u64 = 0x1000;
pub const DEBUGGER_OPTION_USERSPACE_INITIATED_PANIC: u64 = 0x2000;
pub const DEBUGGER_OPTION_INTEGRATED_COPROC_INITIATED_PANIC: u64 = 0x4000;
pub const DEBUGGER_OPTION_USER_WATCHDOG: u64 = 0x8000;
pub const DEBUGGER_INTERNAL_OPTIONS_MASK: u64 = DEBUGGER_INTERNAL_OPTION_THREAD_BACKTRACE;

pub const DEBUGGER_OPTIONS_KNOWN_MASK: u64 = DEBUGGER_OPTION_PANICLOGANDREBOOT
    | DEBUGGER_OPTION_INITPROC_PANIC
    | DEBUGGER_OPTION_COMPANION_PROC_INITIATED_PANIC
    | DEBUGGER_OPTION_SKIP_LOCAL_COREDUMP
    | DEBUGGER_OPTION_ATTEMPTCOREDUMPANDREBOOT
    | DEBUGGER_INTERNAL_OPTION_THREAD_BACKTRACE
    | DEBUGGER_OPTION_PRINT_CPU_USAGE_PANICLOG
    | DEBUGGER_OPTION_SKIP_PANICEND_CALLOUTS
    | DEBUGGER_OPTION_SYNC_ON_PANIC_UNSAFE
    | DEBUGGER_OPTION_USERSPACE_INITIATED_PANIC
    | DEBUGGER_OPTION_INTEGRATED_COPROC_INITIATED_PANIC
    | DEBUGGER_OPTION_USER_WATCHDOG;

/// Returns `true` if `bits` contains only defined Darwin 25 `DB_*` boot-arg flags.
#[inline]
pub const fn is_known_db_boot_arg(bits: u32) -> bool {
    (bits & !DB_KNOWN_BOOT_ARGS_MASK) == 0
}

/// Returns `true` if `bits` contains only defined Darwin 25 `DEBUGGER_OPTION_*` flags.
#[inline]
pub const fn is_known_debugger_option(bits: u64) -> bool {
    (bits & !DEBUGGER_OPTIONS_KNOWN_MASK) == 0
}

/// Returns `true` if `bits` requests an automatic reboot after panic capture.
#[inline]
pub const fn is_debugger_reboot_option(bits: u64) -> bool {
    (bits & (DEBUGGER_OPTION_PANICLOGANDREBOOT | DEBUGGER_OPTION_ATTEMPTCOREDUMPANDREBOOT)) != 0
}

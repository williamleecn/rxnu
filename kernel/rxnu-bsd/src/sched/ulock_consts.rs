#![forbid(unsafe_code)]

//! Stage M63 (`v11.3.0`) & Phase LXII (`M307`, `v61.0.0` GA) — Authoritative Darwin XNU `ulock`
//! (`xnu/bsd/sys/ulock.h`), `bsdthread_ctl` (`xnu/bsd/pthread/bsdthread_private.h`),
//! `THREAD_QOS_*` (`xnu/osfmk/mach/qos.h`), and Turnstile Priority-Inheritance Constants.

// `ulock` operation codes (`UL_OPCODE_MASK = 0xFF`)
pub const UL_COMPARE_AND_WAIT: u32 = 1;
pub const UL_UNFAIR_LOCK: u32 = 2;
pub const UL_COMPARE_AND_WAIT_SHARED: u32 = 3;
pub const UL_UNFAIR_LOCK64_SHARED: u32 = 4;
pub const UL_COMPARE_AND_WAIT64: u32 = 5;
pub const UL_COMPARE_AND_WAIT64_SHARED: u32 = 6;

pub const UL_OPCODE_MASK: u64 = 0x0000_00FF;

// `ulock` flags (`xnu/bsd/sys/ulock.h`)
pub const ULF_WAKE_ALL: u64 = 0x0000_0100;
pub const ULF_WAKE_THREAD: u64 = 0x0000_0200;
pub const ULF_WAKE_ALLOW_NON_OWNER: u64 = 0x0000_0400;

pub const ULF_WAIT_WORKQ_DATA_CONTENTION: u64 = 0x0001_0000;
pub const ULF_WAIT_CANCEL_POINT: u64 = 0x0002_0000;
pub const ULF_WAIT_ADAPTIVE_SPIN: u64 = 0x0004_0000;

pub const ULF_NO_ERRNO: u64 = 0x0100_0000;
pub const ULF_DEADLINE: u64 = 0x0200_0000;

/// Cycle-safe maximum transitive Turnstile priority-inheritance chain hops (`xnu/osfmk/kern/turnstile.h`).
pub const TURNSTILE_MAX_HOP: usize = 8;

/// Bounded adaptive spin iterations when `ULF_WAIT_ADAPTIVE_SPIN` is set and the lock owner is on-core.
pub const ULOCK_ADAPTIVE_SPIN_LIMIT: usize = 64;

// Darwin `THREAD_QOS_*` tiers (`xnu/osfmk/mach/qos.h`)
pub const THREAD_QOS_UNSPECIFIED: u8 = 0;
pub const THREAD_QOS_MAINTENANCE: u8 = 1;
pub const THREAD_QOS_BACKGROUND: u8 = 2;
pub const THREAD_QOS_UTILITY: u8 = 3;
pub const THREAD_QOS_LEGACY: u8 = 4;
pub const THREAD_QOS_USER_INITIATED: u8 = 5;
pub const THREAD_QOS_USER_INTERACTIVE: u8 = 6;

// Canonical XNU Mach scheduler base priorities (`xnu/osfmk/kern/sched.h`)
pub const MAXPRI_THROTTLE: u8 = 4;
pub const BASEPRI_BACKGROUND: u8 = 15;
pub const BASEPRI_UTILITY: u8 = 20;
pub const BASEPRI_DEFAULT: u8 = 31;
pub const BASEPRI_USER_INITIATED: u8 = 37;
pub const BASEPRI_USER_INTERACTIVE: u8 = 47;
pub const MAXPRI_USER: u8 = 63;

// Darwin `#478 bsdthread_ctl` commands (`xnu/bsd/pthread/bsdthread_private.h`)
pub const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
pub const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_END: u64 = 0x80;
pub const BSDTHREAD_CTL_SET_SELF: u64 = 0x100;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_RESET: u64 = 0x200;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH: u64 = 0x400;
pub const BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_ADD: u64 = 0x401;
pub const BSDTHREAD_CTL_QOS_DISPATCH_ASYNC_OVERRIDE_RESET: u64 = 0x402;
pub const BSDTHREAD_CTL_QOS_MAX_PARALLELISM: u64 = 0x800;
pub const BSDTHREAD_CTL_WORKQ_ALLOW_KILL: u64 = 0x1000;
pub const BSDTHREAD_CTL_SET_SELF_THREADNAME: u64 = 0x1000;
pub const BSDTHREAD_CTL_DISPATCH_APPLY_ATTR: u64 = 0x2000;
pub const BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK: u64 = 0x4000;

// Darwin `getpriority`/`setpriority` `which` selectors (`xnu/bsd/sys/resource.h`)
pub const PRIO_PROCESS: i32 = 0;
pub const PRIO_PGRP: i32 = 1;
pub const PRIO_USER: i32 = 2;
pub const PRIO_DARWIN_THREAD: i32 = 3;
pub const PRIO_DARWIN_PROCESS: i32 = 4;
pub const PRIO_DARWIN_BG: i32 = 0x1000;
